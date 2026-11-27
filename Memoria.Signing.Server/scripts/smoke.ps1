<#
.SYNOPSIS
  Smoke test of every Worker route against a running local `wrangler dev` (default http://localhost:8787),
  including the container paths: CSR validate + sign, CRL generation, blocklist signing.
  Uses the STUB dev-login and STUB email (DEV_STUB=1). The developer's test key/CSR is generated with OpenSSL in the
  memoria-signing:local image in a temp dir that is deleted afterwards (tooling only; the server never sees the key).
  Published documents are re-verified with OpenSSL against pki/root.crt.pem and pki/issuing.crt.pem.
#>
param([string]$Base = 'http://localhost:8787')
$ErrorActionPreference = 'Stop'
$server = Split-Path -Parent $PSScriptRoot
$pki = Join-Path $server 'pki'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("memoria-smoke-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
$fail = 0
function Check($name, $cond, $detail = '') { if ($cond) { Write-Host "PASS $name" } else { Write-Host "FAIL $name $detail"; $script:fail++ } }
function Call($method, $path, $body = $null, $token = $null) {
  $h = @{}
  if ($token) { $h.Authorization = "Bearer $token" }
  $p = @{ Method = $method; Uri = "$Base$path"; Headers = $h; UseBasicParsing = $true; TimeoutSec = 120 }
  if ($body -ne $null) { $p.Body = ($body | ConvertTo-Json -Compress); $p.ContentType = 'application/json' }
  try {
    $r = Invoke-WebRequest @p
    # Non-text content types (application/x-pem-file, application/pkix-crl) come back as byte[].
    $b = if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }
    return @{ Status = [int]$r.StatusCode; Body = $b }
  }
  catch { $resp = $_.Exception.Response; $s = if ($resp) { [int]$resp.StatusCode } else { 0 }; return @{ Status = $s; Body = [string]$_.ErrorDetails.Message } }
}
function Ossl([string[]]$a) {
  $ErrorActionPreference = 'Continue' # openssl writes status to stderr
  $out = & docker run --rm -v "${tmp}:/w" -v "${pki}:/pki:ro" -w /w --entrypoint openssl memoria-signing:local @a 2>&1
  return @{ Code = $LASTEXITCODE; Out = ($out | Out-String) }
}

try {
  # --- sessions (STUB dev-login) ---
  $dev = (Call POST /auth/dev-login @{ login = 'smoke-dev'; id = '424242' }).Body | ConvertFrom-Json
  $staff = (Call POST /auth/dev-login @{ login = 'memoria-staff-dev'; id = '1' }).Body | ConvertFrom-Json
  Check 'dev-login developer' ($dev.token -match '^[0-9a-f]{64}$')
  Check 'dev-login staff flagged' ($staff.staff -eq $true)
  Check 'admin requires staff' ((Call GET /admin/pending $null $dev.token).Status -eq 403)
  Check 'csr requires login' ((Call POST /csr @{}).Status -eq 401)

  # --- developer key + CSR (test tooling) ---
  Check 'keygen' ((Ossl @('ecparam','-name','prime256v1','-genkey','-noout','-out','dev.key')).Code -eq 0)
  Check 'csr' ((Ossl @('req','-new','-key','dev.key','-subj','/CN=ignored','-out','dev.csr')).Code -eq 0)
  $csr = [IO.File]::ReadAllText((Join-Path $tmp 'dev.csr'))

  Check 'turnstile required' ((Call POST /csr @{ csrPem = $csr; handle = 'x'; email = 'a@b.test' } $dev.token).Status -eq 400)
  Check 'bad csr rejected by container' ((Call POST /csr @{ csrPem = "-----BEGIN CERTIFICATE REQUEST-----`nAAAA`n-----END CERTIFICATE REQUEST-----"; handle = 'x'; email = 'a@b.test'; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token).Status -in 400,422)

  $email = "smoke$([guid]::NewGuid().ToString('N').Substring(0,8))@example.test"
  $sub = Call POST /csr @{ csrPem = $csr; handle = 'SmokeModder'; org = 'Smoke Org'; email = $email; nexus = 'smoke_nexus'; github = 'smoke-gh'; discord = 'smoke.discord'; sourceSampleRef = 'sample-1'; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token
  Check 'POST /csr' ($sub.Status -eq 201) $sub.Body
  $id = ($sub.Body | ConvertFrom-Json).id

  Check 'approve before email verified refused' ((Call POST "/admin/$id/approve" @{} $staff.token).Status -eq 409)
  $mail = (Call GET "/dev/last-email?to=$email").Body | ConvertFrom-Json
  $code = [regex]::Match($mail.mails[-1].text, '\b(\d{6})\b').Groups[1].Value
  Check 'stub email recorded code' ($code -match '^\d{6}$')
  Check 'wrong code rejected' ((Call POST "/csr/$id/verify-email" @{ code = '000000' }).Status -in 400) 
  Check 'verify-email' ((Call POST "/csr/$id/verify-email" @{ code = $code }).Status -eq 200)
  $st = (Call GET "/csr/$id/status").Body | ConvertFrom-Json
  Check 'status pending+verified' ($st.status -eq 'pending' -and $st.emailVerified)
  $pending = (Call GET /admin/pending $null $staff.token).Body | ConvertFrom-Json
  Check 'admin pending lists request' (@($pending.pending | Where-Object id -eq $id).Count -eq 1)
  Check 'certificate 404 before approval' ((Call GET "/csr/$id/certificate").Status -eq 404)

  # --- approve -> container signs the CSR ---
  $ap = Call POST "/admin/$id/approve" @{ reason = 'smoke' } $staff.token
  Check 'approve (container sign-csr)' ($ap.Status -eq 200) $ap.Body
  $serial = ($ap.Body | ConvertFrom-Json).serial
  $bundle = (Call GET "/csr/$id/certificate").Body
  $certPem = [regex]::Match($bundle, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----').Value
  Set-Content (Join-Path $tmp 'author.pem') $certPem -NoNewline
  $v = Ossl @('verify','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-purpose','codesign','author.pem')
  Check 'author chains Root->Issuing->Author' ($v.Code -eq 0) $v.Out
  $t = (Ossl @('x509','-in','author.pem','-noout','-text','-nameopt','RFC2253')).Out
  # Unknown attribute types print as #<hex DER>; decode the platform-handle values for the check.
  $t = [regex]::Replace($t, '(99999\.1\.2\.\d)=#0C([0-9A-F]{2})([0-9A-F]+)', { param($m) $m.Groups[1].Value + '=' + [Text.Encoding]::UTF8.GetString([byte[]]($m.Groups[3].Value -split '(..)' -ne '' | ForEach-Object { [Convert]::ToByte($_, 16) })) })
  Check 'author CA:FALSE' ($t -match 'CA:FALSE')
  Check 'author codeSigning EKU' ($t -match 'Code Signing')
  Check 'author MemoriaCert=v1 ext' ($t -match '1\.3\.6\.1\.4\.1\.99999\.1\.1' -and $t -match 'MemoriaCert=v1')
  Check 'author subject has CN/O/email/handles' ($t -match 'CN=SmokeModder' -and $t -match 'O=Smoke Org' -and $t -match [regex]::Escape($email) -and $t -match '1\.3\.6\.1\.4\.1\.99999\.1\.2\.1=smoke_nexus' -and $t -match '99999\.1\.2\.2=smoke-gh' -and $t -match '99999\.1\.2\.3=smoke\.discord') ([regex]::Match($t, 'Subject:.*').Value)
  Check 'author pubkey == CSR pubkey' ((Ossl @('x509','-in','author.pem','-noout','-pubkey')).Out -eq (Ossl @('req','-in','dev.csr','-noout','-pubkey')).Out)
  Check 'status approved' ((((Call GET "/csr/$id/status").Body | ConvertFrom-Json).status) -eq 'approved')

  # --- deny path ---
  $sub2 = Call POST /csr @{ csrPem = $csr; handle = 'SmokeDeny'; email = $email; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token
  $id2 = ($sub2.Body | ConvertFrom-Json).id
  Check 'deny' ((Call POST "/admin/$id2/deny" @{ reason = 'smoke deny' } $staff.token).Status -eq 200)
  $s2 = (Call GET "/csr/$id2/status").Body | ConvertFrom-Json
  Check 'status denied with reason' ($s2.status -eq 'denied' -and $s2.reviewReason -eq 'smoke deny')

  # --- revoke -> container regenerates the Issuing CRL ---
  Check 'revoke (container generate-crl)' ((Call POST "/admin/certificates/$serial/revoke" @{ reason = 'keyCompromise: smoke' } $staff.token).Status -eq 200)
  Set-Content (Join-Path $tmp 'issuing.crl') (Call GET /crl/issuing.crl).Body -NoNewline
  $c = Ossl @('crl','-in','issuing.crl','-noout','-text','-verify','-CAfile','/pki/issuing.crt.pem')
  Check 'issuing CRL signature ok' ($c.Code -eq 0 -and $c.Out -match 'verify OK') $c.Out
  Check 'issuing CRL lists serial with reason' ($c.Out -match $serial -and $c.Out -match 'Key Compromise')
  $v2 = Ossl @('verify','-crl_check','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-CRLfile','issuing.crl','author.pem')
  Check 'openssl verify -crl_check reports revoked' ($v2.Code -ne 0 -and $v2.Out -match 'revoked')
  Set-Content (Join-Path $tmp 'root.crl') (Call GET /crl/root.crl).Body -NoNewline
  Check 'root CRL signature ok' ((Ossl @('crl','-in','root.crl','-noout','-verify','-CAfile','/pki/root.crt.pem')).Code -eq 0)

  # --- blocklist -> container signs the JSON ---
  $hash = ('ab' * 32)
  Check 'blocklist add (container sign-blob)' ((Call POST /admin/blocklist @{ sha256 = $hash; reason = 'smoke bad release' } $staff.token).Status -eq 200)
  $env = (Call GET /crl/dll-blocklist.json).Body | ConvertFrom-Json
  [IO.File]::WriteAllBytes((Join-Path $tmp 'payload.bin'), [Text.Encoding]::UTF8.GetBytes($env.payload))
  [IO.File]::WriteAllBytes((Join-Path $tmp 'sig.der'), [Convert]::FromBase64String($env.signature))
  [IO.File]::WriteAllText((Join-Path $tmp 'signer.pem'), "-----BEGIN CERTIFICATE-----`n" + $env.signerCertificate + "`n-----END CERTIFICATE-----`n")
  Check 'blocklist signer is Issuing CA' ((Ossl @('x509','-in','signer.pem','-noout','-fingerprint')).Out -eq (Ossl @('x509','-in','/pki/issuing.crt.pem','-noout','-fingerprint')).Out)
  $pub = Ossl @('x509','-in','signer.pem','-noout','-pubkey'); Set-Content (Join-Path $tmp 'signer.pub') $pub.Out.Trim() -NoNewline
  $ds = Ossl @('dgst','-sha256','-verify','signer.pub','-signature','sig.der','payload.bin')
  Check 'blocklist ECDSA signature verifies' ($ds.Code -eq 0 -and $ds.Out -match 'Verified OK') $ds.Out
  Check 'blocklist contains hash' (@(($env.payload | ConvertFrom-Json).entries | Where-Object { $_.sha256 -eq $hash }).Count -eq 1) $env.payload
  Check 'blocklist remove' ((Call POST /admin/blocklist/remove @{ sha256 = $hash } $staff.token).Status -eq 200)

  # --- admin UI renders ---
  $ui = Invoke-WebRequest "$Base/admin/pending" -Headers @{ Authorization = "Bearer $($staff.token)"; Accept = 'text/html' } -UseBasicParsing
  Check 'admin HTML UI' ($ui.Content -match 'Memoria signing admin' -and $ui.Content -match $serial)
  Check 'unknown route 404' ((Call GET /internal/sign-csr).Status -eq 404)
  # The signing operations are NOT exposed by the public API Worker (only reachable through the service binding).
  Check 'internal sign route not public' ((Call POST /internal/sign-csr @{ csrPem = 'x' }).Status -eq 404)
  Check 'internal sign-blob not public' ((Call POST /internal/sign-blob @{ dataB64 = 'eA==' }).Status -eq 404)
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
if ($fail) { Write-Host "$fail check(s) FAILED"; exit 1 } else { Write-Host 'ALL SMOKE CHECKS PASSED'; exit 0 }
