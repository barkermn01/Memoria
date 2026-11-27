<#
.SYNOPSIS
  Generates the one-time TEST Root + ONE test Issuing CA INSIDE the signing container image (OpenSSL from the image,
  nothing is generated with host tools), then embeds the Root public certificate in Memoria.Signing/EmbeddedRoot.cs.

  Private keys go to Memoria.Signing.Server/keys/ (gitignored). Public certs/CRL go to Memoria.Signing.Server/pki/.
  Also writes the Issuing CA key to the gitignored signing-worker/.dev.vars for local `wrangler dev`.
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
#   The Issuing CA key goes ONLY to signing-worker/.dev.vars (the internal signing Worker); the API Worker's .dev.vars never gets it.
$keyB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $keys 'issuing.key.pem')))
Set-Content (Join-Path $server 'signing-worker\.dev.vars') "ISSUING_CA_KEY_B64=$keyB64"
$devVars = Join-Path $server '.dev.vars'
if (-not (Test-Path $devVars)) { Copy-Item (Join-Path $server '.dev.vars.example') $devVars }

Write-Host "Done. Public certs: $pki ; private keys: $keys (gitignored) ; Root embedded in $cs"
