<#
.SYNOPSIS
  First-time Cloudflare setup for the production Memoria signing site. Idempotent: safe to re-run.
.DESCRIPTION
  Does, in order:
    1. Checks you are logged in to Cloudflare (it NEVER logs in for you: run `npx wrangler login` yourself).
    2. Reminds you that Cloudflare Containers need the Workers Paid plan.
    3. Creates the D1 database, KV namespace and R2 bucket if they do not exist yet (Durable Objects come from the Worker migrations
       on deploy) and writes their ids into wrangler.jsonc env.production (only over REPLACE_* markers; never over a real id).
    4. Asks for your workers.dev account subdomain and the Turnstile site key (stored in tools\.deploy-state.json, gitignored).
    5. Applies the D1 migrations to the REMOTE database.
    6. Asks (no echo) for GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and TURNSTILE_SECRET and stores them DPAPI-protected on this machine
       (%LOCALAPPDATA%\MemoriaSigning\secrets). tools\deploy.ps1 uploads them as Worker secrets. (`wrangler secret put` would prompt
       to create a Worker that does not exist yet on a first run, so deploy uploads them with `--secrets-file` instead.)
  Run tools\pki-ceremony.ps1 first.
.PARAMETER ResetSecrets  Prompt again for the three secrets even if they are already stored.
.PARAMETER Subdomain     Your workers.dev account subdomain (the "<subdomain>" in https://memoria-signing.<subdomain>.workers.dev).
.PARAMETER TurnstileSiteKey  The PUBLIC Turnstile site key of the widget you created for the workers.dev host.
#>
# Named parameters only: a mistyped `--ResetSecrets` must fail, not be taken as the subdomain.
[CmdletBinding(PositionalBinding = $false)]
param(
  [switch]$ResetSecrets,
  [string]$Subdomain,
  [string]$TurnstileSiteKey
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib-common.ps1')
$cfg = Join-Path $script:ServerDir 'wrangler.jsonc'
$workerName = 'memoria-signing'
$d1Name = 'memoria-signing'
$kvTitle = 'memoria-signing-kv'
$r2Name = 'memoria-signing-samples'

# 0. Local prerequisites
foreach ($f in 'root.crt.pem', 'issuing.crt.pem', 'root.crl.pem') {
  if (-not (Test-Path (Join-Path $script:ProdPkiDir $f))) { throw "pki\production\$f is missing. Run tools\pki-ceremony.ps1 first." }
}
if (-not (Test-MemoriaSecret 'ISSUING_CA_KEY_B64') -or -not (Test-MemoriaSecret 'STAFF_CA_KEK_B64')) { throw 'The ceremony secrets are not stored on this machine. Run tools\pki-ceremony.ps1 (or restore %LOCALAPPDATA%\MemoriaSigning\secrets).' }
if (-not (Test-Path (Join-Path $script:ServerDir 'node_modules\.bin\wrangler.cmd'))) { throw 'Run `npm ci` in Memoria.Signing.Server first (wrangler is not installed).' }

# 1. Logged in? (read-only call; never logs in)
$who = Invoke-Wrangler @('whoami') -AllowFail
if ($who.Output -match '(?i)not authenticated|not logged in|You are not' -or $who.Code -ne 0) {
  Write-Host 'You are not logged in to Cloudflare. Run this yourself, then re-run this script:' -ForegroundColor Red
  Write-Host '    npx wrangler login' -ForegroundColor Yellow
  exit 1
}
Write-Host 'Logged in to Cloudflare (wrangler whoami succeeded).' -ForegroundColor Green

# 2. Plan reminder
Write-Host 'REMINDER: Cloudflare Containers (the signing container) require the Workers Paid plan ($5/month). On the Free plan the signing Worker deploy will be refused.' -ForegroundColor Yellow

# Resource commands run from an EMPTY temp dir so wrangler does not offer to edit our config file by itself.
$empty = Join-Path $env:TEMP 'memoria-wrangler-empty'
New-Item -ItemType Directory -Force $empty | Out-Null
$text = Get-Content $cfg -Raw

# 3a. D1
if ($text -match '"database_id":\s*"REPLACE_D1_ID"') {
  $list = (Invoke-Wrangler @('d1', 'list', '--json') -Cwd $empty).Output
  $db = ($list | ConvertFrom-Json) | Where-Object { $_.name -eq $d1Name } | Select-Object -First 1
  if (-not $db) {
    Write-Host "Creating D1 database $d1Name ..." -ForegroundColor Cyan
    Invoke-Wrangler @('d1', 'create', $d1Name) -Cwd $empty | Out-Null
    $list = (Invoke-Wrangler @('d1', 'list', '--json') -Cwd $empty).Output
    $db = ($list | ConvertFrom-Json) | Where-Object { $_.name -eq $d1Name } | Select-Object -First 1
  } else { Write-Host "D1 database $d1Name already exists." }
  if (-not $db -or -not $db.uuid) { throw 'Could not determine the D1 database id.' }
  $text = $text -replace '"database_id":\s*"REPLACE_D1_ID"', "`"database_id`": `"$($db.uuid)`""
} else { Write-Host 'D1 id already written to wrangler.jsonc env.production.' }

# 3b. KV
if ($text -match '"id":\s*"REPLACE_KV_ID"') {
  $list = (Invoke-Wrangler @('kv', 'namespace', 'list') -Cwd $empty).Output
  $ns = ($list | ConvertFrom-Json) | Where-Object { $_.title -eq $kvTitle } | Select-Object -First 1
  if (-not $ns) {
    Write-Host "Creating KV namespace $kvTitle ..." -ForegroundColor Cyan
    Invoke-Wrangler @('kv', 'namespace', 'create', $kvTitle) -Cwd $empty | Out-Null
    $list = (Invoke-Wrangler @('kv', 'namespace', 'list') -Cwd $empty).Output
    $ns = ($list | ConvertFrom-Json) | Where-Object { $_.title -eq $kvTitle } | Select-Object -First 1
  } else { Write-Host "KV namespace $kvTitle already exists." }
  if (-not $ns -or -not $ns.id) { throw 'Could not determine the KV namespace id.' }
  $text = $text -replace '"id":\s*"REPLACE_KV_ID"', "`"id`": `"$($ns.id)`""
} else { Write-Host 'KV id already written to wrangler.jsonc env.production.' }

# 3c. R2
$r2 = (Invoke-Wrangler @('r2', 'bucket', 'list') -Cwd $empty).Output
if ($r2 -notmatch "(?m)^\s*name:\s*$([regex]::Escape($r2Name))\s*$") {
  Write-Host "Creating R2 bucket $r2Name ..." -ForegroundColor Cyan
  Invoke-Wrangler @('r2', 'bucket', 'create', $r2Name) -Cwd $empty | Out-Null
} else { Write-Host "R2 bucket $r2Name already exists." }

# 4. State: workers.dev subdomain + Turnstile site key
$state = Get-DeployState
if ($Subdomain) { Set-StateValue $state 'workersDevSubdomain' $Subdomain }
if (-not $state.workersDevSubdomain) { Set-StateValue $state 'workersDevSubdomain' (Read-Host 'Your workers.dev account subdomain (Cloudflare dashboard > Workers & Pages > Account details > Subdomain)') }
if ($state.workersDevSubdomain -notmatch '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$') { throw 'That is not a valid workers.dev subdomain (lower-case letters, digits, hyphens).' }
Set-StateValue $state 'publicBaseUrl' "https://$workerName.$($state.workersDevSubdomain).workers.dev"
if ($TurnstileSiteKey) { Set-StateValue $state 'turnstileSiteKey' $TurnstileSiteKey }
if (-not $state.turnstileSiteKey) {
  if ($text -match '"TURNSTILE_SITE_KEY":\s*"(?!REPLACE_)([^"]+)"') { Set-StateValue $state 'turnstileSiteKey' $Matches[1] }
  else { Set-StateValue $state 'turnstileSiteKey' (Read-Host 'Turnstile SITE key (public) of the widget for the workers.dev host') }
}
if ($state.turnstileSiteKey -notmatch '^[0-9A-Za-z_-]{8,64}$') { throw 'That does not look like a Turnstile site key.' }
if ($text -match '"TURNSTILE_SITE_KEY":\s*"REPLACE_TURNSTILE_SITE_KEY"') {
  $text = $text -replace '"TURNSTILE_SITE_KEY":\s*"REPLACE_TURNSTILE_SITE_KEY"', "`"TURNSTILE_SITE_KEY`": `"$($state.turnstileSiteKey)`""
}
Set-DeployState $state
[IO.File]::WriteAllText($cfg, $text, (New-Object Text.UTF8Encoding($false)))   # ids written (markers only)
Write-Host "Site URL will be $($state.publicBaseUrl)" -ForegroundColor Green

# 5. Remote D1 migrations
Write-Host 'Applying D1 migrations to the REMOTE database ...' -ForegroundColor Cyan
$m = Invoke-Wrangler @('d1', 'migrations', 'apply', $d1Name, '--remote', '--env', 'production')
Write-Host $m.Output

# 6. Secrets (stored locally, uploaded by deploy.ps1)
foreach ($name in 'GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'TURNSTILE_SECRET') {
  if ((Test-MemoriaSecret $name) -and -not $ResetSecrets) { Write-Host "$name already stored." ; continue }
  $v = Read-Host -AsSecureString "Enter $name (input is hidden)"
  if ((ConvertTo-PlainText $v).Length -lt 8) { throw "$name looks too short." }
  Set-MemoriaSecret $name $v
  Write-Host "$name stored." -ForegroundColor Green
}

Write-Host ''
Write-Host 'Setup complete. Next: tools\deploy.ps1' -ForegroundColor Green
Write-Host "Remember before testing: GitHub App callback URL $($state.publicBaseUrl)/auth/github/callback, Turnstile hostname $workerName.$($state.workersDevSubdomain).workers.dev, Email Service domain memoria.modcdn.win, custom domain pki.memoria.modcdn.win (docs\mod-signing-deploy.md)." -ForegroundColor Yellow
