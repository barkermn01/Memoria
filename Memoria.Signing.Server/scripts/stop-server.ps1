<#
.SYNOPSIS
  Stops the local signing server started by start-server.ps1 (wrangler/workerd inside WSL and the signing container).
  Keeps the local database (requests, certificates, revocations). Use reset-server.ps1 to wipe it as well.
#>
param([string]$Distro = 'Ubuntu')
$server = Split-Path -Parent $PSScriptRoot
$script = '/mnt/' + $server.Substring(0, 1).ToLower() + ($server.Substring(2) -replace '\\', '/') + '/scripts/wsl-dev.sh'
wsl -d $Distro -- bash $script stop | Out-Null
docker ps -q --filter 'ancestor=memoria-signing:local' | ForEach-Object { docker rm -f $_ } | Out-Null
Write-Host 'Signing server stopped.'
