<#
.SYNOPSIS
  Stops the local signing server and deletes its local state (D1 database, KV, saved simulated emails),
  so the next start-server.ps1 begins from an empty database. Does not touch your certificates or keys on Windows.
#>
param([string]$Distro = 'Ubuntu')
$server = Split-Path -Parent $PSScriptRoot
$script = '/mnt/' + $server.Substring(0, 1).ToLower() + ($server.Substring(2) -replace '\\', '/') + '/scripts/wsl-dev.sh'
wsl -d $Distro -- bash $script reset | Out-Null
docker ps -q --filter 'ancestor=memoria-signing:local' | ForEach-Object { docker rm -f $_ } | Out-Null
Write-Host 'Signing server stopped and local state deleted. Run start-server.ps1 to start fresh.'
