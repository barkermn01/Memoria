<#
.SYNOPSIS
  Starts `wrangler dev` (inside WSL2, see wsl-dev.sh), waits for readiness, runs the E2E tests
  (Memoria.Signing.Tests, Category=E2E, MEMORIA_SIGNING_E2E=1), then stops wrangler and cleans up.
  LOCAL ONLY: never deploys, never logs in. Prereq: tools/gen-test-pki.ps1 has been run, Docker Desktop is up.
  Use -NoStart to run against an already running stack.
#>
param([switch]$NoStart, [string]$Distro = 'Ubuntu', [int]$TimeoutSec = 600)
$ErrorActionPreference = 'Stop'
$server = Split-Path -Parent $PSScriptRoot
$repo = Split-Path -Parent $server
$script = '/mnt/' + $server.Substring(0, 1).ToLower() + ($server.Substring(2) -replace '\\', '/') + '/scripts/wsl-dev.sh'
$base = 'http://localhost:8787'
$proc = $null
$log = Join-Path ([IO.Path]::GetTempPath()) ("memoria-wrangler-" + [guid]::NewGuid() + ".log")
$code = 1
try {
  if (-not $NoStart) {
    wsl -d $Distro -- bash $script install | Out-Host
    wsl -d $Distro -- bash $script migrate | Out-Host
    $proc = Start-Process wsl -ArgumentList @('-d', $Distro, '--', 'bash', $script, 'dev') -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err"
  }
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ($true) {
    try { if ((Invoke-WebRequest "$base/crl/root.crl" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { break } } catch { }
    if ((Get-Date) -gt $deadline) { throw "wrangler dev did not become ready within $TimeoutSec s (log: $log)" }
    Start-Sleep -Seconds 3
  }
  Write-Host 'wrangler dev is up'
  $env:MEMORIA_SIGNING_E2E = '1'
  $env:MEMORIA_SIGNING_URL = $base
  dotnet test (Join-Path $repo 'Memoria.Signing.sln') --filter 'Category=E2E' --logger 'console;verbosity=normal'
  $code = $LASTEXITCODE
}
finally {
  Remove-Item Env:\MEMORIA_SIGNING_E2E, Env:\MEMORIA_SIGNING_URL -ErrorAction SilentlyContinue
  if ($proc) {
    # Stop wrangler inside WSL, then the wrapper process.
    wsl -d $Distro -- bash -c "pkill -f 'wrangler dev' ; pkill -f workerd" 2>$null | Out-Null
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    # Local D1/KV simulator state of the WSL-native copy (test requests, certs, revocations).
    wsl -d $Distro -- bash -c 'rm -rf "$(getent passwd "$(id -un)" | cut -d: -f6)/memoria-signing-poc/.wrangler"' 2>$null | Out-Null
    docker ps -q --filter 'ancestor=memoria-signing:local' | ForEach-Object { docker rm -f $_ } | Out-Null
  }
  Remove-Item $log, "$log.err" -ErrorAction SilentlyContinue
}
exit $code
