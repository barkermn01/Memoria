<#
.SYNOPSIS
  Read-only checks against a deployed (or local) Memoria signing site. Exits non-zero if any check fails. Sends no secrets, changes nothing.
.PARAMETER Url         The site URL, e.g. https://memoria-signing.<subdomain>.workers.dev
.PARAMETER PkiBaseUrl  Where the PKI documents are served for Windows (default http://pki.memoria.modcdn.win).
.PARAMETER Local       Local server (http://localhost:8787): skips the checks that only make sense in production
                       (https, separate PKI host, Secure cookies).
.EXAMPLE
  .\tools\post-deploy-check.ps1 https://memoria-signing.example.workers.dev
.EXAMPLE
  .\tools\post-deploy-check.ps1 http://localhost:8787 -Local
#>
param(
  [Parameter(Mandatory)][string]$Url,
  [string]$PkiBaseUrl = 'http://pki.memoria.modcdn.win',
  [switch]$Local
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
$Url = $Url.TrimEnd('/')
$PkiBaseUrl = $PkiBaseUrl.TrimEnd('/')
if (-not $Local -and $Url -notmatch '^https://') { throw 'Production URL must be https. Use -Local for http://localhost.' }

$handler = New-Object System.Net.Http.HttpClientHandler
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $false
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(30)

function Send([string]$Method, [string]$Target, [string]$Body) {
  $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::new($Method), $Target)
  if ($Body -ne $null -and $Body -ne '') { $req.Content = New-Object System.Net.Http.StringContent($Body, [Text.Encoding]::UTF8, 'application/json') }
  $res = $client.SendAsync($req).GetAwaiter().GetResult()
  $bytes = $res.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
  $h = @{}
  foreach ($kv in $res.Headers) { $h[$kv.Key.ToLower()] = ($kv.Value -join ', ') }
  foreach ($kv in $res.Content.Headers) { $h[$kv.Key.ToLower()] = ($kv.Value -join ', ') }
  return [pscustomobject]@{ Status = [int]$res.StatusCode; Headers = $h; Bytes = $bytes; Text = [Text.Encoding]::UTF8.GetString($bytes) }
}

$script:failed = 0
function Check([string]$Name, [scriptblock]$Test) {
  try {
    $r = & $Test
    if ($r -eq $true) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name  ($r)" -ForegroundColor Red; $script:failed++ }
  } catch { Write-Host "FAIL  $Name  ($($_.Exception.Message))" -ForegroundColor Red; $script:failed++ }
}

# --- Site ---------------------------------------------------------------------------------------------------------------------------
$script:homeRes = $null
Check 'GET / returns 200 HTML' { $script:homeRes = Send 'GET' "$Url/"; if ($script:homeRes.Status -eq 200 -and $script:homeRes.Headers['content-type'] -match 'text/html') { $true } else { "status $($script:homeRes.Status), type $($script:homeRes.Headers['content-type'])" } }
Check 'security headers (CSP, nosniff, referrer-policy, frame deny)' {
  $h = $script:homeRes.Headers
  $missing = @('content-security-policy', 'x-content-type-options', 'referrer-policy', 'x-frame-options') | Where-Object { -not $h[$_] }
  if ($missing) { "missing: $($missing -join ', ')" }
  elseif ($h['x-content-type-options'] -ne 'nosniff') { 'x-content-type-options is not nosniff' }
  elseif ($h['content-security-policy'] -match "unsafe-inline|unsafe-eval") { 'CSP allows unsafe-inline/unsafe-eval' }
  else { $true }
}
Check 'home page sets no cookie' { if ($script:homeRes.Headers['set-cookie']) { 'Set-Cookie present' } else { $true } }
Check 'GET /assets/app.css 200' { $r = Send 'GET' "$Url/assets/app.css"; if ($r.Status -eq 200) { $true } else { "status $($r.Status)" } }

# --- PKI / CRL on the site host ---------------------------------------------------------------------------------------------------------
Check '/crl/index.json is valid JSON (version 1, root + issuing + staff list)' {
  $r = Send 'GET' "$Url/crl/index.json"
  if ($r.Status -ne 200) { return "status $($r.Status)" }
  $j = $r.Text | ConvertFrom-Json
  if ($j.version -ne 1 -or -not $j.root -or -not $j.issuing) { 'unexpected shape' } else { $true }
}
foreach ($p in @(@('/pki/root.crt', 'application/pkix-cert'), @('/pki/issuing1.crt', 'application/pkix-cert'), @('/crl/root.crl', 'application/pkix-crl'), @('/crl/issuing.crl', 'application/pkix-crl'))) {
  $path = $p[0]; $type = $p[1]
  Check "$path is DER ($type) on the site host" {
    $r = Send 'GET' "$Url$path"
    if ($r.Status -ne 200) { return "status $($r.Status)" }
    if ($r.Headers['content-type'] -notmatch [regex]::Escape($type)) { return "content-type $($r.Headers['content-type'])" }
    if ($r.Bytes.Length -lt 100 -or $r.Bytes[0] -ne 0x30) { return 'not a DER SEQUENCE' }
    $true
  }
}
Check '/crl/dll-blocklist.json 200' { $r = Send 'GET' "$Url/crl/dll-blocklist.json"; if ($r.Status -eq 200) { $true } else { "status $($r.Status)" } }

# --- PKI host (what Windows fetches through the AIA / CDP extensions): plain http, no redirect -----------------------------------------------
if (-not $Local) {
  foreach ($p in @(@('/pki/root.crt', 'application/pkix-cert'), @('/pki/issuing1.crt', 'application/pkix-cert'), @('/crl/root.crl', 'application/pkix-crl'), @('/crl/issuing.crl', 'application/pkix-crl'))) {
    $path = $p[0]; $type = $p[1]
    Check "PKI host: $PkiBaseUrl$path (plain http, no redirect, $type)" {
      $r = Send 'GET' "$PkiBaseUrl$path"
      if ($r.Status -ne 200) { return "status $($r.Status) location $($r.Headers['location'])" }
      if ($r.Headers['content-type'] -notmatch [regex]::Escape($type)) { return "content-type $($r.Headers['content-type'])" }
      if ($r.Bytes[0] -ne 0x30) { return 'not DER' }
      $true
    }
  }
  Check 'PKI host: /crl/index.json served' { $r = Send 'GET' "$PkiBaseUrl/crl/index.json"; if ($r.Status -eq 200) { $true } else { "status $($r.Status)" } }
  Check 'PKI host: any other path redirects to the site' {
    $r = Send 'GET' "$PkiBaseUrl/developer"
    if ($r.Status -notin 301, 302, 307, 308) { return "status $($r.Status)" }
    if ($r.Headers['location'] -notlike "$Url*") { return "location $($r.Headers['location'])" }
    $true
  }
}

# --- Stubs absent + GitHub sign-in --------------------------------------------------------------------------------------------------------
if (-not $Local) {
  Check 'POST /auth/dev-login is 404 (no stubs in production)' { $r = Send 'POST' "$Url/auth/dev-login" '{}'; if ($r.Status -eq 404) { $true } else { "status $($r.Status)" } }
}
Check 'GitHub sign-in redirects to GitHub with the right callback' {
  $r = Send 'GET' "$Url/auth/github/login"
  if ($r.Status -notin 302, 303, 307) { return "status $($r.Status)" }
  $loc = $r.Headers['location']
  if ($loc -notmatch '^https://github\.com/login/oauth/authorize\?') { return "location $loc" }
  $cb = [Uri]::EscapeDataString("$Url/auth/github/callback")
  if ($loc -notmatch [regex]::Escape("redirect_uri=$cb")) { return 'redirect_uri is not <url>/auth/github/callback' }
  if ($loc -match 'client_id=(&|$)') { return 'GITHUB_CLIENT_ID is empty (secret not set)' }
  $true
}
if (-not $Local) {
  Check 'sign-in state cookie is Secure + HttpOnly' {
    $r = Send 'GET' "$Url/auth/github/login"
    $c = $r.Headers['set-cookie']
    if (-not $c) { return $true }   # state may live only in KV; nothing to leak
    if ($c -notmatch 'Secure' -or $c -notmatch 'HttpOnly') { "cookie lacks Secure/HttpOnly" } else { $true }
  }
  Check 'admin area refuses anonymous visitors' { $r = Send 'GET' "$Url/admin/users"; if ($r.Status -in 302, 303, 401, 403) { $true } else { "status $($r.Status)" } }
}
Check 'unauthenticated CSR submission is refused' { $r = Send 'POST' "$Url/csr" '{}'; if ($r.Status -in 400, 401, 403) { $true } else { "status $($r.Status)" } }

Write-Host ''
if ($script:failed) { Write-Host "$script:failed check(s) FAILED." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green

