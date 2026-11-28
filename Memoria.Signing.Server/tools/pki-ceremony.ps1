<#
.SYNOPSIS
  PRODUCTION key ceremony: creates the Memoria Root CA and Issuing CA 1 inside the signing container image (OpenSSL from the image,
  no host OpenSSL), and the key-encryption key (KEK) for the staff CA keys.
.DESCRIPTION
  What it produces
    * Root PRIVATE key  -> ONLY at -RootKeyPath (you choose, e.g. a removable drive), encrypted with the passphrase you type.
                           It is never written to the repo, never to %TEMP%, never in plaintext on disk.
    * Public documents  -> Memoria.Signing.Server\pki\production\ : root.crt.pem, issuing.crt.pem, root.crl.pem (+ root-ca-db\ bookkeeping
                           used by root-sign-crl.ps1). These are public and may be committed later.
    * Issuing CA key + STAFF_CA_KEK_B64 -> stored DPAPI-protected (only this Windows user on this machine can read them) under
                           %LOCALAPPDATA%\MemoriaSigning\secrets. tools\deploy.ps1 uploads them to the signing Worker as secrets with
                           `wrangler deploy --secrets-file` (a temp file that is deleted right after). They are never in the repo.
                           (`wrangler secret put` cannot be used here: the signing Worker does not exist before the first deploy.)
  Refuses to run if production PKI files already exist, unless -Force (which REPLACES the production Root: every certificate ever issued
  under the old one stops being trusted by clients built with it).
.PARAMETER RootKeyPath   Full path of the encrypted Root key file to create (outside the repo). Prompted for if omitted.
.PARAMETER PkiBaseUrl    Baked into AIA/CDP of the Issuing CA. Default http://pki.memoria.modcdn.win
.PARAMETER OutDir        Where the public documents go. Default Memoria.Signing.Server\pki\production. (Used by tests with a temp dir.)
.PARAMETER SkipSecretStore  Do not store the Issuing CA key / KEK (tests only: the ceremony output cannot be deployed without them).
.PARAMETER Passphrase    SecureString passphrase (tests only; normally you are prompted and it is never echoed).
.EXAMPLE
  .\tools\pki-ceremony.ps1
.EXAMPLE
  .\tools\pki-ceremony.ps1 -RootKeyPath E:\memoria-root.key.enc.pem
#>
# Named parameters only: a mistyped `--Force` must fail, not be taken as the Root key path.
[CmdletBinding(PositionalBinding = $false)]
param(
  [string]$RootKeyPath,
  [string]$PkiBaseUrl = 'http://pki.memoria.modcdn.win',
  [string]$OutDir,
  [switch]$Force,
  [switch]$SkipSecretStore,
  [Security.SecureString]$Passphrase
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib-common.ps1')

if (-not $OutDir) { $OutDir = $script:ProdPkiDir }
$OutDir = [IO.Path]::GetFullPath($OutDir)
if ($PkiBaseUrl -notmatch '^https?://[A-Za-z0-9.-]+(:\d+)?$') { throw "PkiBaseUrl must look like http://host (no trailing slash or path): $PkiBaseUrl" }

# 1. Refuse to clobber an existing production PKI.
$existing = @('root.crt.pem', 'issuing.crt.pem', 'root.crl.pem', 'root-ca-db') | ForEach-Object { Join-Path $OutDir $_ } | Where-Object { Test-Path $_ }
if (-not $SkipSecretStore) { $existing += @('ISSUING_CA_KEY_B64', 'STAFF_CA_KEK_B64') | Where-Object { Test-MemoriaSecret $_ } | ForEach-Object { "stored secret $_" } }
if ($existing -and -not $Force) {
  Write-Host 'A production PKI already exists:' -ForegroundColor Red
  $existing | ForEach-Object { Write-Host "  $_" }
  throw 'Refusing to run. Re-running replaces the production Root. Pass -Force only if you really mean it.'
}
if ($existing) { Write-Warning 'Forcing: the previous production Root/Issuing CA will be replaced. Certificates under the old Root stop being trusted by clients built with it.' }

# 2. Where the Root key goes (outside the repo).
if (-not $RootKeyPath) {
  Write-Host 'The Root private key must live OFFLINE (e.g. on a removable drive that you keep somewhere safe). It is encrypted with your passphrase.' -ForegroundColor Cyan
  $RootKeyPath = Read-Host 'Full path for the encrypted Root key file (example E:\memoria-root.key.enc.pem)'
}
$RootKeyPath = [IO.Path]::GetFullPath($RootKeyPath)
if (Test-InsideRepo $RootKeyPath) { throw "RootKeyPath must be OUTSIDE the repository ($script:RepoRoot). Production private material is never kept in the repo." }
$rootDir = Split-Path -Parent $RootKeyPath
if (-not (Test-Path $rootDir)) { throw "Directory $rootDir does not exist (is the removable drive plugged in?)." }
if ((Test-Path $RootKeyPath) -and -not $Force) { throw "$RootKeyPath already exists. Choose another path or pass -Force." }
$keyName = Split-Path -Leaf $RootKeyPath

# 3. Passphrase (never echoed, never logged).
if (-not $Passphrase) {
  Write-Host 'Choose a long passphrase for the Root key. If you lose it or the key file, the Root can never sign again.' -ForegroundColor Cyan
  $Passphrase = Read-SecurePair 'Root key passphrase'
}
if ((ConvertTo-PlainText $Passphrase).Length -lt 12) { throw 'Passphrase must be at least 12 characters.' }

Ensure-Image
New-Item -ItemType Directory -Force $OutDir | Out-Null
if ($Force) { Remove-Item -Recurse -Force (Join-Path $OutDir 'root-ca-db') -ErrorAction SilentlyContinue }
$tmp = Join-Path $env:TEMP ('memoria-ceremony-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
Restrict-ToCurrentUser $tmp
try {
  # The passphrase reaches the container through an environment variable that is NOT on any command line.
  $env:MEMORIA_ROOT_PASS = ConvertTo-PlainText $Passphrase
  Write-Host 'Running the ceremony inside the container...' -ForegroundColor Cyan
  $ErrorActionPreference = 'Continue'   # docker/openssl write progress to stderr; the exit code is checked explicitly
  docker run --rm --user root --entrypoint sh `
    -e MEMORIA_ROOT_PASS -e "PKI_BASE_URL=$PkiBaseUrl" -e "ROOT_KEY_NAME=$keyName" `
    -v "${OutDir}:/pki" -v "${rootDir}:/rootkey" -v "${tmp}:/secrets" -v "$($script:ToolsDir):/tools:ro" `
    $script:Image -c 'ROOT_PASS="$MEMORIA_ROOT_PASS" sh /tools/ceremony.sh'
  $code = $LASTEXITCODE
  $env:MEMORIA_ROOT_PASS = $null
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw "The ceremony failed inside the container (exit $code). Nothing was stored." }
  if (-not (Test-Path $RootKeyPath)) { throw 'The encrypted Root key was not written.' }

  if (-not $SkipSecretStore) {
    $issuingPem = [IO.File]::ReadAllBytes((Join-Path $tmp 'issuing.key.pem'))
    $kek = (Get-Content (Join-Path $tmp 'staff-ca-kek.b64') -Raw).Trim()
    Set-MemoriaSecret 'ISSUING_CA_KEY_B64' (ConvertTo-SecureString -String ([Convert]::ToBase64String($issuingPem)) -AsPlainText -Force)
    Set-MemoriaSecret 'STAFF_CA_KEK_B64' (ConvertTo-SecureString -String $kek -AsPlainText -Force)
    Write-Host "Issuing CA key and staff-CA KEK stored DPAPI-protected in $script:SecretDir" -ForegroundColor Green
  }
} finally {
  $env:MEMORIA_ROOT_PASS = $null
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue   # contained the plaintext Issuing CA key and KEK
}

Write-Host ''
Write-Host 'DONE. Production PKI created.' -ForegroundColor Green
Write-Host "  Root cert / Issuing cert / Root CRL : $OutDir   (public; safe to commit)"
Write-Host "  Root PRIVATE key (encrypted)        : $RootKeyPath"
Write-Host ''
Write-Host 'DO THIS NOW' -ForegroundColor Yellow
Write-Host '  1. Copy the encrypted Root key file to a SECOND offline medium (a backup in a different place) and unplug both.'
Write-Host '  2. Write the passphrase down and store it separately from the key. Without BOTH, the Root can never be used again.'
Write-Host '  3. The Root is used again only for tools\root-sign-crl.ps1 (rare). Day-to-day staff changes use only the Issuing CA.'
Write-Host '  4. Back up %LOCALAPPDATA%\MemoriaSigning\secrets as well if you want to be able to redeploy from another machine'
Write-Host '     (losing STAFF_CA_KEK_B64 loses every staff CA key; see docs\mod-signing-deploy.md).'
Write-Host '  5. Next: tools\deploy-setup.ps1, then tools\deploy.ps1.'
Write-Host '  6. The CLI release (tools\build-cli-release.ps1) embeds the new Root: build it AFTER this ceremony, never before.'

