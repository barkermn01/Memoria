<#
.SYNOPSIS
  RARE offline operation: re-issues the production Root CRL with the passphrase-protected Root key, optionally revoking an Issuing CA.
.DESCRIPTION
  Plug in the offline medium that holds the encrypted Root key. The key is read inside the signing container (never copied elsewhere,
  never decrypted on the host). Output: Memoria.Signing.Server\pki\production\root.crl.pem (+ root-ca-db\ bookkeeping, which keeps
  the CRL number increasing and remembers earlier revocations).
  The Root CRL ships inside the Worker bundle, so afterwards run tools\deploy.ps1 to publish it. Clients refresh it within 24h.
.PARAMETER RootKeyPath   The encrypted Root key file made by pki-ceremony.ps1.
.PARAMETER RevokeCertPath  Optional PEM of an Issuing CA (signed by this Root) to put on the CRL. Revoking an Issuing CA invalidates
                         every staff CA and author certificate under it.
.PARAMETER Reason        keyCompromise (default), cACompromise, superseded, cessationOfOperation
.PARAMETER OutDir        Folder with root.crt.pem / root-ca-db (default pki\production). Used by tests.
.EXAMPLE
  .\tools\root-sign-crl.ps1 -RootKeyPath E:\memoria-root.key.enc.pem
#>
param(
  [Parameter(Mandatory)][string]$RootKeyPath,
  [string]$RevokeCertPath,
  [ValidateSet('keyCompromise', 'CACompromise', 'superseded', 'cessationOfOperation')][string]$Reason = 'keyCompromise',
  [string]$OutDir,
  [Security.SecureString]$Passphrase
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib-common.ps1')

if (-not $OutDir) { $OutDir = $script:ProdPkiDir }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$RootKeyPath = [IO.Path]::GetFullPath($RootKeyPath)
if (-not (Test-Path $RootKeyPath)) { throw "Root key file not found: $RootKeyPath (is the offline medium plugged in?)" }
if (Test-InsideRepo $RootKeyPath) { throw 'The Root key must be OUTSIDE the repository.' }
foreach ($f in 'root.crt.pem', 'root-ca-db\index.txt', 'root-ca-db\crlnumber') { if (-not (Test-Path (Join-Path $OutDir $f))) { throw "Missing $OutDir\$f. Run tools\pki-ceremony.ps1 first." } }

if (-not $Passphrase) { $Passphrase = Read-Host -AsSecureString 'Root key passphrase' }
Ensure-Image

$dockerArgs = @('run', '--rm', '--user', 'root', '--entrypoint', 'sh',
  '-e', 'MEMORIA_ROOT_PASS', '-e', "ROOT_KEY_NAME=$(Split-Path -Leaf $RootKeyPath)",
  '-v', "${OutDir}:/pki", '-v', "$(Split-Path -Parent $RootKeyPath):/rootkey:ro", '-v', "$($script:ToolsDir):/tools:ro")
if ($RevokeCertPath) {
  $RevokeCertPath = [IO.Path]::GetFullPath($RevokeCertPath)
  if (-not (Test-Path $RevokeCertPath)) { throw "Certificate to revoke not found: $RevokeCertPath" }
  $dockerArgs += @('-v', "$(Split-Path -Parent $RevokeCertPath):/revoke:ro", '-e', "REVOKE_FILE=$(Split-Path -Leaf $RevokeCertPath)", '-e', "REVOKE_REASON=$Reason")
}
$dockerArgs += @($script:Image, '-c', 'ROOT_PASS="$MEMORIA_ROOT_PASS" sh /tools/root-sign-crl.sh')
try {
  $ErrorActionPreference = 'Continue'   # docker/openssl write progress to stderr; exit code checked below
  $env:MEMORIA_ROOT_PASS = ConvertTo-PlainText $Passphrase
  & docker @dockerArgs
  $code = $LASTEXITCODE
} finally { $env:MEMORIA_ROOT_PASS = $null; $ErrorActionPreference = 'Stop' }
if ($code -ne 0) { throw "Root CRL signing failed (exit $code). Nothing was changed." }

Write-Host ''
Write-Host "New Root CRL: $OutDir\root.crl.pem" -ForegroundColor Green
Write-Host 'Now run tools\deploy.ps1 to publish it (it ships in the Worker bundle), then unplug and store the Root key offline again.' -ForegroundColor Yellow

