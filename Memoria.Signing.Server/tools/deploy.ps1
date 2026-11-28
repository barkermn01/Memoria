<#
.SYNOPSIS
  Deploys the production Memoria signing site to YOUR Cloudflare account: signing Worker (with its container) first, then the API Worker.
.DESCRIPTION
  Prerequisites: tools\pki-ceremony.ps1 and tools\deploy-setup.ps1 done, `npx wrangler login` done, Docker Desktop running
  (wrangler builds and pushes the container image with Docker), Workers Paid plan.
  Order: checks -> signing Worker (secrets ISSUING_CA_KEY_B64 + STAFF_CA_KEK_B64 uploaded via a temp --secrets-file that is deleted
  immediately) -> pending REMOTE D1 migrations -> API Worker (PUBLIC_BASE_URL passed with --var; GitHub/Turnstile secrets uploaded the
  same way). Prints the workers.dev URL.
  `wrangler deploy` with Containers runs natively on Windows (Docker Desktop is the only requirement per the Cloudflare docs); only
  `wrangler dev` with Containers needs WSL. This script therefore deploys from Windows PowerShell.
  -DryRun builds both Workers with `wrangler deploy --dry-run` (no upload, no login needed, no secrets read).
.PARAMETER SkipChecks  Skip `npm run check:isolation` and `npm run typecheck`.
.PARAMETER DryRun      Validate only (no deploy, no cloud calls).
.PARAMETER PublicBaseUrl  Override the URL used for --dry-run (default: the one saved by deploy-setup).
#>
# Named parameters only: a mistyped `--DryRun` must fail, not be taken as the URL (and then do a real deploy).
[CmdletBinding(PositionalBinding = $false)]
param([switch]$SkipChecks, [switch]$DryRun, [string]$PublicBaseUrl)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib-common.ps1')
$cfg = Join-Path $script:ServerDir 'wrangler.jsonc'
# wrangler rejects `alias` inside an environment, so the PRODUCTION PKI documents are selected here with --alias. Without it the TEST PKI would
# be bundled and both Workers refuse to serve (pkiKind check), but never leave this out.
$alias = 'memoria-pki:' + ((Join-Path $script:ProdPkiDir 'production-pki.ts') -replace '\\', '/')
$text = Get-Content $cfg -Raw

foreach ($f in 'root.crt.pem', 'issuing.crt.pem', 'root.crl.pem') {
  if (-not (Test-Path (Join-Path $script:ProdPkiDir $f))) { throw "pki\production\$f is missing. Run tools\pki-ceremony.ps1 first." }
}
$state = Get-DeployState
if (-not $PublicBaseUrl) { $PublicBaseUrl = $state.publicBaseUrl }
if (-not $PublicBaseUrl) { throw 'No site URL known. Run tools\deploy-setup.ps1 first.' }
if ($PublicBaseUrl -notmatch '^https://[a-z0-9.-]+$') { throw "PublicBaseUrl must be an https origin without a path: $PublicBaseUrl" }
if (-not $DryRun) {
  $left = [regex]::Matches($text, 'REPLACE_[A-Z0-9_]+') | ForEach-Object Value | Where-Object { $_ -ne 'REPLACE_PUBLIC_BASE_URL' } | Sort-Object -Unique
  if ($left) { throw "wrangler.jsonc still has placeholders: $($left -join ', '). Run tools\deploy-setup.ps1." }
  foreach ($n in 'ISSUING_CA_KEY_B64', 'STAFF_CA_KEK_B64', 'GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'TURNSTILE_SECRET') {
    if (-not (Test-MemoriaSecret $n)) { throw "Secret $n is not stored. Run tools\deploy-setup.ps1 / tools\pki-ceremony.ps1." }
  }
  Assert-Docker
  $who = Invoke-Wrangler @('whoami') -AllowFail
  if ($who.Output -match '(?i)not authenticated|not logged in|You are not' -or $who.Code -ne 0) {
    Write-Host 'You are not logged in to Cloudflare. Run `npx wrangler login` yourself, then re-run this script.' -ForegroundColor Red
    exit 1
  }
}
if (-not $SkipChecks) {
  Push-Location $script:ServerDir
  try {
    npm run check:isolation; if ($LASTEXITCODE) { throw 'check:isolation failed' }
    npm run typecheck; if ($LASTEXITCODE) { throw 'typecheck failed' }
  } finally { Pop-Location }
}

if ($DryRun) {
  Write-Host '== Dry run: signing Worker' -ForegroundColor Cyan
  $r = Invoke-Wrangler @('deploy', '-c', 'signing-worker/wrangler.jsonc', '--env', 'production', '--alias', $alias, '--dry-run', '--outdir', (Join-Path $env:TEMP 'memoria-dry-signing'))
  Write-Host $r.Output
  Write-Host '== Dry run: API Worker' -ForegroundColor Cyan
  $r = Invoke-Wrangler @('deploy', '--env', 'production', '--alias', $alias, '--dry-run', '--var', "PUBLIC_BASE_URL:$PublicBaseUrl", '--outdir', (Join-Path $env:TEMP 'memoria-dry-api'))
  Write-Host $r.Output
  Remove-Item -Recurse -Force (Join-Path $env:TEMP 'memoria-dry-signing'), (Join-Path $env:TEMP 'memoria-dry-api') -ErrorAction SilentlyContinue
  Write-Host 'Dry run OK (nothing was deployed).' -ForegroundColor Green
  return
}

# 1. Signing Worker (+ container image build/push with Docker).
Write-Host '== Deploying the signing Worker (builds and pushes the container image; the first run is slow)' -ForegroundColor Cyan
$sf = New-SecretsFile @('ISSUING_CA_KEY_B64', 'STAFF_CA_KEK_B64')
try {
  Push-Location $script:ServerDir
  npx --no-install wrangler deploy -c signing-worker/wrangler.jsonc --env production --alias $alias --secrets-file $sf
  if ($LASTEXITCODE) { throw 'Signing Worker deploy failed.' }
} finally { Pop-Location; Remove-SecretsFile $sf }

# 2. Remote migrations (before the API Worker that needs the new schema).
Write-Host '== Applying pending REMOTE D1 migrations' -ForegroundColor Cyan
$m = Invoke-Wrangler @('d1', 'migrations', 'apply', 'memoria-signing', '--remote', '--env', 'production')
Write-Host $m.Output

# 3. API Worker.
Write-Host '== Deploying the API Worker' -ForegroundColor Cyan
$sf = New-SecretsFile @('GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'TURNSTILE_SECRET')
try {
  Push-Location $script:ServerDir
  npx --no-install wrangler deploy --env production --alias $alias --var "PUBLIC_BASE_URL:$PublicBaseUrl" --secrets-file $sf
  if ($LASTEXITCODE) { throw 'API Worker deploy failed.' }
} finally { Pop-Location; Remove-SecretsFile $sf }

Write-Host ''
Write-Host "Deployed: $PublicBaseUrl" -ForegroundColor Green
Write-Host 'Containers can take a few minutes to provision after the first deploy; early signing requests may fail until then.'
Write-Host "Next: tools\post-deploy-check.ps1 $PublicBaseUrl" -ForegroundColor Yellow

