<#
.SYNOPSIS
  Generates the one-time TEST Root + ONE test Issuing CA INSIDE the signing container image (OpenSSL from the image,
  nothing is generated with host tools). 4-tier PKI: Root -> Issuing CA -> Staff CA -> Author.

  Private keys go to Memoria.Signing.Server/keys/ (gitignored). Public certs/CRL go to Memoria.Signing.Server/pki/.
  Also writes the Issuing CA key and the staff-CA key-encryption key (STAFF_CA_KEK_B64) to the gitignored
  signing-worker/.dev.vars for local `wrangler dev`.
  The C# verifier embeds pki/root.crt.pem at BUILD time (MemoriaPki=Test), so nothing is rewritten in source any more:
  rebuild Memoria.Signing after regenerating.
  Refuses to overwrite an existing PKI unless -Force is given.
#>
param(
  [switch]$Force,
  # Baked into the Issuing CA's AIA / CDP extensions. Local default points at the local server.
  [string]$PkiBaseUrl = 'http://localhost:8787'
)
$ErrorActionPreference = 'Continue' # docker writes progress to stderr; we check $LASTEXITCODE explicitly
$server = Split-Path -Parent $PSScriptRoot
$keys = Join-Path $server 'keys'
$pki = Join-Path $server 'pki'
$tools = Join-Path $server 'tools'
$image = 'memoria-signing:local'

if ((Test-Path (Join-Path $pki 'root.crt.pem')) -and -not $Force) { throw "PKI already exists in $pki. Use -Force to regenerate (this changes the embedded Root)." }
New-Item -ItemType Directory -Force $keys, $pki | Out-Null

docker build -t $image (Join-Path $server 'container')
if ($LASTEXITCODE) { throw 'docker build failed' }

docker run --rm --user root --entrypoint sh -e "PKI_BASE_URL=$PkiBaseUrl" `
  -v "${keys}:/keys" -v "${pki}:/pki" -v "${tools}:/tools:ro" $image /tools/gen-pki.sh
if ($LASTEXITCODE) { throw 'PKI generation failed' }

# Local-only secrets for wrangler dev (gitignored). Never printed.
#   The Issuing CA key and the staff CA KEK go ONLY to signing-worker/.dev.vars (the internal signing Worker);
#   the API Worker's .dev.vars never gets them.
$keyB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $keys 'issuing.key.pem')))
$kekB64 = (Get-Content (Join-Path $keys 'staff-ca-kek.b64') -Raw).Trim()
Set-Content (Join-Path $server 'signing-worker\.dev.vars') @("ISSUING_CA_KEY_B64=$keyB64", "STAFF_CA_KEK_B64=$kekB64")
$devVars = Join-Path $server '.dev.vars'
if (-not (Test-Path $devVars)) { Copy-Item (Join-Path $server '.dev.vars.example') $devVars }

Write-Host "Done. Public certs: $pki ; private keys: $keys (gitignored). Rebuild Memoria.Signing so the new Root is embedded."
