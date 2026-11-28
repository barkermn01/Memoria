<#
.SYNOPSIS
  Starts the local "Cloudflare" signing server (API Worker + signing Worker + signing container) at http://localhost:8787.
.DESCRIPTION
  Run from PowerShell on Windows. wrangler cannot run Cloudflare Containers on native Windows, so this script runs
  wrangler inside your WSL2 Ubuntu distro for you (via wsl.exe). You never run the .sh file yourself.
  Steps: checks Docker, installs packages + typecheck (skip with -SkipInstall), applies D1 migrations, then runs
  `wrangler dev` in THIS window. Logs (requests, simulated emails) print here. Press Ctrl+C to stop.
  LOCAL ONLY: never deploys, never logs in to Cloudflare.
.EXAMPLE
  .\scripts\start-server.ps1
.EXAMPLE
  .\scripts\start-server.ps1 -SkipInstall
#>
# -E2EStubs: start with the AUTOMATED-TEST-ONLY stubs (dev-login + KV mailbox) for scripts\smoke.ps1. Never for manual testing.
param([switch]$SkipInstall, [switch]$E2EStubs, [string]$Distro = 'Ubuntu')
$ErrorActionPreference = 'Stop'
$server = Split-Path -Parent $PSScriptRoot
# Path of wsl-dev.sh as seen from inside WSL (e.g. /mnt/d/code/Memoria/Memoria.Signing.Server/scripts/wsl-dev.sh).
$script = '/mnt/' + $server.Substring(0, 1).ToLower() + ($server.Substring(2) -replace '\\', '/') + '/scripts/wsl-dev.sh'

docker info *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop is not running. Start it, wait until it says "Engine running", then run this again.' }

if (-not $SkipInstall) {
  Write-Host '== Installing packages and type-checking (inside WSL)...' -ForegroundColor Cyan
  wsl -d $Distro -- bash $script install
  if ($LASTEXITCODE -ne 0) { throw 'Install failed (see output above).' }
}
Write-Host '== Applying D1 migrations to the local database...' -ForegroundColor Cyan
wsl -d $Distro -- bash $script migrate
if ($LASTEXITCODE -ne 0) { throw 'Migration failed (see output above).' }

Write-Host '== Starting the server. It is ready when the log shows "Ready on http://0.0.0.0:8787".' -ForegroundColor Cyan
Write-Host '   Open http://localhost:8787 from Windows. The first start builds the container image and is slow.' -ForegroundColor Cyan
Write-Host '   Keep this window open: requests and simulated emails are printed here. Ctrl+C to stop.' -ForegroundColor Cyan
if ($E2EStubs) { Write-Host '   E2E STUB MODE: dev-login bypass + KV mailbox enabled (automated tests only).' -ForegroundColor Yellow }
wsl -d $Distro -- bash $script $(if ($E2EStubs) { 'dev-e2e' } else { 'dev' })
