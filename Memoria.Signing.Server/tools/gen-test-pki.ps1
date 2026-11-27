<#
.SYNOPSIS
  Generates the one-time TEST Root + ONE test Issuing CA INSIDE the signing container image (OpenSSL from the image,
  nothing is generated with host tools), then embeds the Root public certificate in Memoria.Signing/EmbeddedRoot.cs.

  Private keys go to Memoria.Signing.Server/keys/ (gitignored). Public certs/CRL go to Memoria.Signing.Server/pki/.
  Also (re)writes the gitignored .dev.vars with the Issuing CA key for local `wrangler dev`.
  Refuses to overwrite an existing PKI unless -Force is given (the Root public key is embedded in the C# verifier).
#>
param([switch]$Force)
$ErrorActionPreference = 'Continue' # docker writes progress to stderr; we check $LASTEXITCODE explicitly
$server = Split-Path -Parent $PSScriptRoot
$keys = Join-Path $server 'keys'
$pki = Join-Path $server 'pki'
$tools = Join-Path $server 'tools'
$repo = Split-Path -Parent $server
$image = 'memoria-signing:local'

if ((Test-Path (Join-Path $pki 'root.crt.pem')) -and -not $Force) { throw "PKI already exists in $pki. Use -Force to regenerate (this changes the embedded Root)." }
New-Item -ItemType Directory -Force $keys, $pki | Out-Null

docker build -t $image (Join-Path $server 'container')
if ($LASTEXITCODE) { throw 'docker build failed' }

docker run --rm --user root --entrypoint sh `
  -v "${keys}:/keys" -v "${pki}:/pki" -v "${tools}:/tools:ro" $image /tools/gen-pki.sh
if ($LASTEXITCODE) { throw 'PKI generation failed' }

# Embed the Root PUBLIC certificate in the C# verifier.
$rootPem = (Get-Content (Join-Path $pki 'root.crt.pem') -Raw).Trim() -replace "`r", ''
$cs = Join-Path $repo 'Memoria.Signing\EmbeddedRoot.cs'
$src = Get-Content $cs -Raw
$pattern = '(?s)public const string RootCertificatePem = @?"[^"]*";'
if ($src -notmatch $pattern) { throw "Could not find RootCertificatePem in $cs" }
$replacement = 'public const string RootCertificatePem = @"' + "`n" + $rootPem + "`n" + '";'
$src = [regex]::Replace($src, $pattern, { param($m) $replacement })
[IO.File]::WriteAllText($cs, $src, (New-Object Text.UTF8Encoding($false)))

# Local-only secrets for wrangler dev (gitignored). Keep existing non-key lines if the file exists.
$devVars = Join-Path $server '.dev.vars'
$keyB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $keys 'issuing.key.pem')))
$lines = @()
if (Test-Path $devVars) { $lines = Get-Content $devVars | Where-Object { $_ -notmatch '^ISSUING_CA_KEY_B64=' } }
else { $lines = Get-Content (Join-Path $server '.dev.vars.example') | Where-Object { $_ -notmatch '^ISSUING_CA_KEY_B64=' } }
$lines += "ISSUING_CA_KEY_B64=$keyB64"
Set-Content $devVars $lines

Write-Host "Done. Public certs: $pki ; private keys: $keys (gitignored) ; Root embedded in $cs"
