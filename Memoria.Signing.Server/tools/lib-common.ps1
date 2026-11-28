# Shared helpers for the production tools (dot-sourced by pki-ceremony / root-sign-crl / deploy-setup / deploy / ...).
# Works on Windows PowerShell 5.1 and PowerShell 7. Contains NO secrets.

$script:ServerDir = Split-Path -Parent $PSScriptRoot
$script:RepoRoot = Split-Path -Parent $script:ServerDir
$script:ToolsDir = $PSScriptRoot
$script:ProdPkiDir = Join-Path $script:ServerDir 'pki\production'
$script:Image = 'memoria-signing:local'
$script:StateFile = Join-Path $PSScriptRoot '.deploy-state.json'   # gitignored; non-secret deploy facts only

# Production secrets never go in the repo. They live DPAPI-protected (only THIS Windows user on THIS machine can decrypt) here.
$script:SecretDir = Join-Path $env:LOCALAPPDATA 'MemoriaSigning\secrets'

function Test-InsideRepo([string]$Path) {
  $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') + '\'
  $repo = [IO.Path]::GetFullPath($script:RepoRoot).TrimEnd('\') + '\'
  return $full.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-PlainText([Security.SecureString]$Secure) {
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

function Set-MemoriaSecret([string]$Name, [Security.SecureString]$Value) {
  New-Item -ItemType Directory -Force $script:SecretDir | Out-Null
  $path = Join-Path $script:SecretDir "$Name.dpapi"
  ConvertFrom-SecureString -SecureString $Value | Set-Content -Path $path -Encoding ASCII
}
function Test-MemoriaSecret([string]$Name) { Test-Path (Join-Path $script:SecretDir "$Name.dpapi") }
function Get-MemoriaSecret([string]$Name) {
  $path = Join-Path $script:SecretDir "$Name.dpapi"
  if (-not (Test-Path $path)) { return $null }
  return ConvertTo-SecureString -String ((Get-Content $path -Raw).Trim())
}

# Writes the named secrets to a JSON file for `wrangler deploy --secrets-file` in a private temp dir. Caller MUST delete it (use try/finally).
function New-SecretsFile([string[]]$Names) {
  $dir = Join-Path $env:TEMP ('memoria-secrets-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $dir | Out-Null
  Restrict-ToCurrentUser $dir
  $obj = [ordered]@{}
  foreach ($n in $Names) {
    $s = Get-MemoriaSecret $n
    if (-not $s) { throw "Secret $n is not stored. Run tools\deploy-setup.ps1 (or tools\pki-ceremony.ps1)." }
    $obj[$n] = ConvertTo-PlainText $s
  }
  $file = Join-Path $dir 'secrets.json'
  [IO.File]::WriteAllText($file, ($obj | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
  return $file
}
function Remove-SecretsFile([string]$File) {
  if ($File -and (Test-Path $File)) { Remove-Item -Recurse -Force (Split-Path -Parent $File) -ErrorAction SilentlyContinue }
}

# Removes inherited ACEs so only the current user can read the directory.
function Restrict-ToCurrentUser([string]$Dir) {
  try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -Path $Dir -AclObject $acl
  } catch { Write-Warning "Could not restrict ACL on $Dir : $($_.Exception.Message)" }
}

function Assert-Docker {
  docker info *> $null
  if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop is not running. Start it, wait for "Engine running", then run this again.' }
}

function Ensure-Image {
  Assert-Docker
  docker image inspect $script:Image *> $null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Building the signing image ($script:Image)..." -ForegroundColor Cyan
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    docker build -t $script:Image (Join-Path $script:ServerDir 'container')
    $ErrorActionPreference = $prev
    if ($LASTEXITCODE -ne 0) { throw 'docker build failed' }
  }
}

function Read-SecurePair([string]$Prompt) {
  while ($true) {
    $a = Read-Host -AsSecureString $Prompt
    $b = Read-Host -AsSecureString 'Repeat it'
    if ((ConvertTo-PlainText $a) -ceq (ConvertTo-PlainText $b)) { return $a }
    Write-Host 'The two entries differ. Try again.' -ForegroundColor Yellow
  }
}

function Get-DeployState {
  if (Test-Path $script:StateFile) { return (Get-Content $script:StateFile -Raw | ConvertFrom-Json) }
  return [pscustomobject]@{}
}
function Set-DeployState($State) { $State | ConvertTo-Json | Set-Content -Path $script:StateFile -Encoding UTF8 }
function Set-StateValue($State, [string]$Name, $Value) {
  if ($State.PSObject.Properties[$Name]) { $State.$Name = $Value } else { $State | Add-Member -NotePropertyName $Name -NotePropertyValue $Value }
}

# Wrangler wrapper that fails loudly. Runs in the server dir unless -Cwd is given.
# Always runs the server's own pinned wrangler (node_modules, from `npm ci`) by absolute path: `npx --no-install wrangler`
# only searches the CURRENT directory's node_modules, so it fails when -Cwd is the empty temp dir used for account-level commands.
function Invoke-Wrangler([string[]]$WranglerArgs, [string]$Cwd = $script:ServerDir, [switch]$AllowFail) {
  $wranglerJs = Join-Path $script:ServerDir 'node_modules\wrangler\bin\wrangler.js'
  if (-not (Test-Path $wranglerJs)) { throw "wrangler is not installed in $script:ServerDir. Run 'npm ci' there first." }
  Push-Location $Cwd
  $prev = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'   # wrangler/docker write progress to stderr; success is judged by the exit code
    $out = & node $wranglerJs @WranglerArgs 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
  } finally { $ErrorActionPreference = $prev; Pop-Location }
  if ($code -ne 0 -and -not $AllowFail) { throw "wrangler $($WranglerArgs -join ' ') failed (exit $code):`n$($out -join "`n")" }
  return [pscustomobject]@{ Code = $code; Output = ($out -join "`n") }
}


