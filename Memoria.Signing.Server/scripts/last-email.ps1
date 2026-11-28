<#
.SYNOPSIS
  Shows the most recent email "sent" by the local server. Locally, Cloudflare Email Service is simulated:
  nothing is delivered, the message text is saved to a file inside WSL. This prints that file.
.EXAMPLE
  .\scripts\last-email.ps1          # newest email
  .\scripts\last-email.ps1 -Count 3 # the 3 newest
#>
param([int]$Count = 1, [string]$Distro = 'Ubuntu')
$server = Split-Path -Parent $PSScriptRoot
$script = '/mnt/' + $server.Substring(0, 1).ToLower() + ($server.Substring(2) -replace '\\', '/') + '/scripts/wsl-dev.sh'
$out = wsl -d $Distro -- bash $script last-email $Count
if (-not $out -or ($out -join '') -eq 'NO_EMAIL') {
  Write-Host 'No simulated emails found. Is the server running (start-server.ps1), and did the request succeed?'
  exit 1
}
$out
