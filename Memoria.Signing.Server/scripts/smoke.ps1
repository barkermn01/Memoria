<#
.SYNOPSIS
  Smoke test of every Worker route against a running local `wrangler dev` (default http://localhost:8787),
  including the container paths: CSR validate + sign, CRL generation, blocklist signing.
  Run against `wsl-dev.sh dev-e2e` (needs the AUTOMATED-E2E-ONLY stubs: dev-login + KV mailbox; the interactive stack\n  uses real GitHub login and the simulated Cloudflare send_email binding). Also checks the GitHub login redirects\n  (needs GITHUB_CLIENT_ID/SECRET in .dev.vars; values are never printed). The developer's test key/CSR is generated with OpenSSL in the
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
  # --- sessions (E2E-ONLY dev-login stub) ---
  $dev = (Call POST /auth/dev-login @{ login = 'smoke-dev'; id = '424242' }).Body | ConvertFrom-Json
  $staff = (Call POST /auth/dev-login @{ login = 'memoria-staff-dev'; id = '900000001' }).Body | ConvertFrom-Json
  $staff2 = (Call POST /auth/dev-login @{ login = 'memoria-staff-dev-2'; id = '900000002' }).Body | ConvertFrom-Json
  $admin = (Call POST /auth/dev-login @{ login = 'memoria-admin-dev'; id = '900000003' }).Body | ConvertFrom-Json
  Check 'dev-login developer' ($dev.token -match '^[0-9a-f]{64}$')
  Check 'dev-login staff flagged (role from the DB)' ($staff.staff -eq $true -and $staff.role -eq 'staff' -and $staff2.staff -eq $true)
  Check 'dev-login admin flagged' ($admin.admin -eq $true -and $admin.role -eq 'admin')
  Check 'admin requires staff' ((Call GET /admin/pending $null $dev.token).Status -eq 403)
  Check 'users cannot administer roles' ((Call POST '/admin/users/424242/role' @{ role = 'admin' } $dev.token).Status -eq 403)
  Check 'staff cannot administer roles' ((Call POST '/admin/users/424242/role' @{ role = 'admin' } $staff.token).Status -eq 403)
  Check 'csr requires login' ((Call POST /csr @{}).Status -eq 401)

  # --- developer key + CSR (test tooling) ---
  Check 'keygen' ((Ossl @('ecparam','-name','prime256v1','-genkey','-noout','-out','dev.key')).Code -eq 0)
  Check 'csr' ((Ossl @('req','-new','-key','dev.key','-subj','/CN=ignored','-out','dev.csr')).Code -eq 0)
  $csr = [IO.File]::ReadAllText((Join-Path $tmp 'dev.csr'))
  Check 'keygen 2' ((Ossl @('ecparam','-name','prime256v1','-genkey','-noout','-out','dev2.key')).Code -eq 0)
  Check 'csr 2' ((Ossl @('req','-new','-key','dev2.key','-subj','/CN=ignored','-out','dev2.csr')).Code -eq 0)
  $csr2 = [IO.File]::ReadAllText((Join-Path $tmp 'dev2.csr'))
  Check 'handle over 30 chars refused' ((Call POST /csr @{ csrPem = $csr; handle = ('h' * 31); email = 'a@b.test'; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token).Status -eq 400)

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

  # --- approve -> container creates the approving staffer's Staff CA (first approval) and signs the CSR with it ---
  $ap = Call POST "/admin/$id/approve" @{ reason = 'smoke' } $staff.token
  Check 'approve (container create-staff-ca + sign-csr)' ($ap.Status -eq 200) $ap.Body
  $apj = $ap.Body | ConvertFrom-Json
  $serial = $apj.serial
  $staffSerial = $apj.staffCaSerial
  Check 'approval names the staff CA serial' ($staffSerial -match '^[0-9A-F]{2,40}$')
  $bundle = (Call GET "/csr/$id/certificate").Body
  $pems = [regex]::Matches($bundle, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----') | ForEach-Object { $_.Value }
  Check 'bundle = author + staff CA + issuing CA' ($pems.Count -eq 3)
  Set-Content (Join-Path $tmp 'author.pem') $pems[0] -NoNewline
  Set-Content (Join-Path $tmp 'staff.pem') $pems[1] -NoNewline
  $v = Ossl @('verify','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-untrusted','staff.pem','-purpose','codesign','author.pem')
  Check 'author chains Root->Issuing->Staff CA->Author (openssl verify)' ($v.Code -eq 0) $v.Out
  $vs = Ossl @('verify','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','staff.pem')
  Check 'staff CA chains Root->Issuing->Staff CA' ($vs.Code -eq 0) $vs.Out
  $vx = Ossl @('verify','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-purpose','codesign','author.pem')
  Check 'author does NOT chain without its staff CA (4 tiers)' ($vx.Code -ne 0)
  $tOf = { param($f) $x = (Ossl @('x509','-in',$f,'-noout','-text','-nameopt','RFC2253')).Out; [regex]::Replace($x, '(99999\.1\.2\.\d)=#0C([0-9A-F]{2})([0-9A-F]+)', { param($m) $m.Groups[1].Value + '=' + [Text.Encoding]::UTF8.GetString([byte[]]($m.Groups[3].Value -split '(..)' -ne '' | ForEach-Object { [Convert]::ToByte($_, 16) })) }) }
  # Unknown attribute types print as #<hex DER>; the platform-handle values are decoded for the check.
  $t = & $tOf 'author.pem'
  Check 'author CA:FALSE' ($t -match 'CA:FALSE')
  Check 'author codeSigning EKU' ($t -match 'Code Signing')
  Check 'author MemoriaCert=v1 ext' ($t -match '1\.3\.6\.1\.4\.1\.99999\.1\.1' -and $t -match 'MemoriaCert=v1')
  Check 'author CN = Memoria Developer Certificate for <handle>' ($t -match 'CN=Memoria Developer Certificate for SmokeModder') ([regex]::Match($t, 'Subject:.*').Value)
  Check 'author subject has O + handle attributes (.2.4 handle, .2.1-.2.3 platforms)' ($t -match 'O=Smoke Org' -and $t -match '99999\.1\.2\.4=SmokeModder' -and $t -match '99999\.1\.2\.1=smoke_nexus' -and $t -match '99999\.1\.2\.2=smoke-gh' -and $t -match '99999\.1\.2\.3=smoke\.discord') ([regex]::Match($t, 'Subject:.*').Value)
  Check 'author has NO e-mail by default (opt-in)' ($t -notmatch [regex]::Escape($email) -and $t -notmatch '1\.2\.840\.113549\.1\.9\.1' -and $t -notmatch 'emailAddress')
  Check 'author AIA caIssuers -> its staff CA (DER .crt on PKI_BASE_URL)' ($t -match [regex]::Escape("CA Issuers - URI:$Base/pki/staff/$staffSerial.crt")) ([regex]::Match($t, 'CA Issuers.*').Value)
  Check 'author CDP -> its staff CA CRL' ($t -match [regex]::Escape("URI:$Base/crl/staff/$staffSerial.crl"))
  $ts = & $tOf 'staff.pem'
  Check 'staff CA: CA:TRUE, pathlen 0, keyCertSign, CN + id attribute' ($ts -match 'CA:TRUE, pathlen:0' -and $ts -match 'Certificate Sign' -and $ts -match 'CN=Memoria Staff CA for memoria-staff-dev' -and $ts -match '99999\.1\.2\.5=900000001') ([regex]::Match($ts, 'Subject:.*').Value)
  Check 'staff CA AIA -> issuing, CDP -> issuing CRL' ($ts -match [regex]::Escape("CA Issuers - URI:$Base/pki/issuing1.crt") -and $ts -match [regex]::Escape("URI:$Base/crl/issuing.crl"))
  Check 'author pubkey == CSR pubkey' ((Ossl @('x509','-in','author.pem','-noout','-pubkey')).Out -eq (Ossl @('req','-in','dev.csr','-noout','-pubkey')).Out)
  Check 'status approved' ((((Call GET "/csr/$id/status").Body | ConvertFrom-Json).status) -eq 'approved')
  $iss = Invoke-WebRequest "$Base/pki/issuing1.crt" -UseBasicParsing
  Check 'issuing cert served as DER pkix-cert' ($iss.Headers['Content-Type'] -match 'application/pkix-cert')

  # --- DER endpoints (what Windows fetches through AIA/CDP) validated with OpenSSL ---
  foreach ($f in @(@('/pki/root.crt','root.der'), @('/pki/issuing1.crt','issuing.der'), @("/pki/staff/$staffSerial.crt",'staffca.der'))) {
    $r = Invoke-WebRequest "$Base$($f[0])" -UseBasicParsing
    Check "GET $($f[0]) is DER pkix-cert" ($r.Headers['Content-Type'] -match 'application/pkix-cert')
    [IO.File]::WriteAllBytes((Join-Path $tmp $f[1]), $r.Content)
    Check "$($f[1]) parses as DER" ((Ossl @('x509','-inform','DER','-in',$f[1],'-noout','-subject')).Code -eq 0)
  }
  Check 'DER staff cert == bundle staff cert' ((Ossl @('x509','-inform','DER','-in','staffca.der','-noout','-fingerprint')).Out -eq (Ossl @('x509','-in','staff.pem','-noout','-fingerprint')).Out)
  foreach ($f in @(@('/crl/root.crl','root.crl.der'), @('/crl/issuing.crl','issuing.crl.der'), @("/crl/staff/$staffSerial.crl",'staff.crl.der'))) {
    $r = Invoke-WebRequest "$Base$($f[0])" -UseBasicParsing
    Check "GET $($f[0]) is DER pkix-crl" ($r.Headers['Content-Type'] -match 'application/pkix-crl')
    [IO.File]::WriteAllBytes((Join-Path $tmp $f[1]), $r.Content)
    Check "$($f[1]) parses as DER CRL" ((Ossl @('crl','-inform','DER','-in',$f[1],'-noout','-issuer')).Code -eq 0)
  }
  Check 'unknown staff CA 404' ((Call GET '/pki/staff/DEADBEEF.crt').Status -eq 404 -and (Call GET '/crl/staff/DEADBEEF.crl').Status -eq 404)
  $idx = (Call GET /crl/index.json).Body | ConvertFrom-Json
  Check 'crl index lists root, issuing and the staff CA' ($idx.version -eq 1 -and $idx.root.crl -and $idx.issuing.crl -and @($idx.staff | Where-Object { $_.serial -eq $staffSerial }).Count -eq 1) ((Call GET /crl/index.json).Body)
  $p7 = Invoke-WebRequest "$Base/developer/requests/$id/certificate.p7b" -Headers @{ Authorization = "Bearer $($dev.token)" } -UseBasicParsing
  [IO.File]::WriteAllBytes((Join-Path $tmp 'chain.p7b'), $p7.Content)
  $p7o = Ossl @('pkcs7','-inform','DER','-in','chain.p7b','-print_certs','-noout')
  Check '.p7b is a PKCS#7 certs-only bundle of 4 certs (author, staff CA, issuing CA, Root)' ($p7o.Code -eq 0 -and ([regex]::Matches($p7o.Out, 'subject=')).Count -eq 4) $p7o.Out

  # --- deny path ---
  $sub2 = Call POST /csr @{ csrPem = $csr; handle = 'SmokeDeny'; email = $email; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token
  $id2 = ($sub2.Body | ConvertFrom-Json).id
  Check 'deny' ((Call POST "/admin/$id2/deny" @{ reason = 'smoke deny' } $staff.token).Status -eq 200)
  $s2 = (Call GET "/csr/$id2/status").Body | ConvertFrom-Json
  Check 'status denied with reason' ($s2.status -eq 'denied' -and $s2.reviewReason -eq 'smoke deny')

  # --- second request: e-mail opt-in, approved by the OTHER staffer (own staff CA) ---
  $email2 = "smoke$([guid]::NewGuid().ToString('N').Substring(0,8))@example.test"
  $sub3 = Call POST /csr @{ csrPem = $csr2; handle = 'SmokeEmail'; email = $email2; emailInCert = $true; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token
  Check 'POST /csr with emailInCert' ($sub3.Status -eq 201) $sub3.Body
  $id3 = ($sub3.Body | ConvertFrom-Json).id
  $mail2 = (Call GET "/dev/last-email?to=$email2").Body | ConvertFrom-Json
  $code2 = [regex]::Match($mail2.mails[-1].text, '\b(\d{6})\b').Groups[1].Value
  Check 'verify-email 2' ((Call POST "/csr/$id3/verify-email" @{ code = $code2 }).Status -eq 200)
  $ap2 = Call POST "/admin/$id3/approve" @{ reason = 'smoke 2' } $staff2.token
  Check 'approve by staffer 2' ($ap2.Status -eq 200) $ap2.Body
  $ap2j = $ap2.Body | ConvertFrom-Json
  Check 'staffer 2 signs with a DIFFERENT staff CA' ($ap2j.staffCaSerial -match '^[0-9A-F]{2,40}$' -and $ap2j.staffCaSerial -ne $staffSerial)
  $b2 = (Call GET "/csr/$id3/certificate").Body
  Set-Content (Join-Path $tmp 'author2.pem') ([regex]::Match($b2, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----').Value) -NoNewline
  $t2 = & $tOf 'author2.pem'
  Check 'author 2 HAS the e-mail (opted in) and the Developer Certificate CN' ($t2 -match [regex]::Escape($email2) -and $t2 -match 'CN=Memoria Developer Certificate for SmokeEmail')

  # --- revoke the author -> republishes ONLY its staff CA's CRL ---
  $revBefore = (Call GET "/crl/staff/$($ap2j.staffCaSerial).crl.pem").Body
  Check 'revoke (container generate-crl, staff CA)' ((Call POST "/admin/certificates/$serial/revoke" @{ reason = 'keyCompromise: smoke' } $staff.token).Status -eq 200)
  Set-Content (Join-Path $tmp 'staff.crl') (Call GET "/crl/staff/$staffSerial.crl.pem").Body -NoNewline
  $c = Ossl @('crl','-in','staff.crl','-noout','-text','-verify','-CAfile','staff.pem')
  Check 'staff CRL signature ok (verified against the staff CA)' ($c.Code -eq 0 -and $c.Out -match 'verify OK') $c.Out
  Check 'staff CRL lists the author serial with reason Key Compromise' ($c.Out -match $serial -and $c.Out -match 'Key Compromise')
  Check 'other staffer CRL untouched by the revoke' ((Call GET "/crl/staff/$($ap2j.staffCaSerial).crl.pem").Body -eq $revBefore)
  Set-Content (Join-Path $tmp 'root.crl') (Call GET /crl/root.crl.pem).Body -NoNewline
  Set-Content (Join-Path $tmp 'issuing.crl') (Call GET /crl/issuing.crl.pem).Body -NoNewline
  $v2 = Ossl @('verify','-crl_check_all','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-untrusted','staff.pem','-CRLfile','root.crl','-CRLfile','issuing.crl','-CRLfile','staff.crl','author.pem')
  Check 'openssl verify -crl_check_all reports the author revoked' ($v2.Code -ne 0 -and $v2.Out -match 'revoked') $v2.Out
  Check 'root CRL signature ok' ((Ossl @('crl','-in','root.crl','-noout','-verify','-CAfile','/pki/root.crt.pem')).Code -eq 0)
  Check 'issuing CRL signature ok' ((Ossl @('crl','-in','issuing.crl','-noout','-verify','-CAfile','/pki/issuing.crt.pem')).Code -eq 0)
  Check 'same-key re-request after keyCompromise refused' ((Call POST /csr @{ csrPem = $csr; handle = 'SmokeAgain'; email = $email; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token).Status -in 400,409)

  # --- two-person revoke of staffer 1's staff CA -> Issuing CA CRL ---
  $pr = Call POST "/admin/staff-cas/$staffSerial/propose-revoke" @{ reason = 'smoke abuse' } $staff.token
  Check 'propose revoke' ($pr.Status -in 200,201) $pr.Body
  $pid1 = ($pr.Body | ConvertFrom-Json).proposalId
  Check 'proposer cannot confirm' ((Call POST "/admin/staff-cas/proposals/$pid1/confirm" @{} $staff.token).Status -eq 403)
  Check 'non-staff cannot confirm' ((Call POST "/admin/staff-cas/proposals/$pid1/confirm" @{} $dev.token).Status -eq 403)
  Check 'second person (admin) confirms' ((Call POST "/admin/staff-cas/proposals/$pid1/confirm" @{} $admin.token).Status -eq 200)
  Set-Content (Join-Path $tmp 'issuing.crl') (Call GET /crl/issuing.crl.pem).Body -NoNewline
  $ic = Ossl @('crl','-in','issuing.crl','-noout','-text','-verify','-CAfile','/pki/issuing.crt.pem')
  Check 'issuing CRL lists the revoked staff CA with reason CA Compromise' ($ic.Code -eq 0 -and $ic.Out -match $staffSerial -and $ic.Out -match 'CA Compromise') $ic.Out
  $s2pems = [regex]::Matches($b2, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----') | ForEach-Object { $_.Value }
  Set-Content (Join-Path $tmp 'staff2.pem') $s2pems[1] -NoNewline
  Set-Content (Join-Path $tmp 'staff2.crl') (Call GET "/crl/staff/$($ap2j.staffCaSerial).crl.pem").Body -NoNewline
  $v3 = Ossl @('verify','-crl_check_all','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-untrusted','staff2.pem','-CRLfile','root.crl','-CRLfile','issuing.crl','-CRLfile','staff2.crl','-purpose','codesign','author2.pem')
  Check 'author 2 (other staff CA) still verifies with all three CRL tiers' ($v3.Code -eq 0) $v3.Out
  $v4 = Ossl @('verify','-crl_check_all','-CAfile','/pki/root.crt.pem','-untrusted','/pki/issuing.crt.pem','-untrusted','staff.pem','-CRLfile','root.crl','-CRLfile','issuing.crl','-CRLfile','staff.crl','-purpose','codesign','author.pem')
  Check 'author under the revoked staff CA is refused (revoked)' ($v4.Code -ne 0 -and $v4.Out -match 'revoked') $v4.Out
  Check 'retire (owner)' ((Call POST "/admin/staff-cas/$($ap2j.staffCaSerial)/retire" @{} $staff2.token).Status -eq 200)
  Set-Content (Join-Path $tmp 'issuing.crl') (Call GET /crl/issuing.crl.pem).Body -NoNewline
  Check 'retired staff CA is on no CRL' ((Ossl @('crl','-in','issuing.crl','-noout','-text')).Out -notmatch $ap2j.staffCaSerial)
  # --- roles (admin) and the block register ---
  $victim = (Call POST /auth/dev-login @{ login = 'smoke-promote'; id = '424243' }).Body | ConvertFrom-Json
  Check 'admin promotes user to staff' ((Call POST '/admin/users/424243/role' @{ role = 'staff' } $admin.token).Status -eq 200)
  Check 'promoted user can use staff routes' ((Call GET /admin/pending $null $victim.token).Status -eq 200)
  Check 'admin demotes again; access is immediate' ((Call POST '/admin/users/424243/role' @{ role = 'user' } $admin.token).Status -eq 200 -and (Call GET /admin/pending $null $victim.token).Status -eq 403)
  Check 'invalid role refused' ((Call POST '/admin/users/424243/role' @{ role = 'root' } $admin.token).Status -eq 400)
  $bl = Call POST /admin/blocked/developer @{ github_id = '424242'; reason = 'smoke block'; show_reason = $true } $staff2.token
  Check 'block developer' ($bl.Status -eq 200) $bl.Body
  $bs = Call POST /csr @{ csrPem = $csr2; handle = 'SmokeBlk'; email = 'blk@example.test'; turnstileToken = 'XXXX.DUMMY.TOKEN.XXXX' } $dev.token
  Check 'blocked developer gets 403 with the reason' ($bs.Status -eq 403 -and $bs.Body -match 'smoke block') $bs.Body
  Check 'unblock developer' ((Call POST /admin/blocked/developer/unblock @{ github_id = '424242' } $staff2.token).Status -eq 200)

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
  $ui = Invoke-WebRequest "$Base/admin/certificates" -Headers @{ Authorization = "Bearer $($staff.token)"; Accept = 'text/html' } -UseBasicParsing
  Check 'admin HTML UI (certificates page)' ($ui.Content -match 'Memoria' -and $ui.Content -match $serial)
  $aud = Invoke-WebRequest "$Base/admin/audit" -Headers @{ Authorization = "Bearer $($staff.token)"; Accept = 'text/html' } -UseBasicParsing
  Check 'audit log records approve/deny/revoke/blocklist' ($aud.Content -match 'request.approve' -and $aud.Content -match 'request.deny' -and $aud.Content -match 'certificate.revoke' -and $aud.Content -match 'blocklist.add' -and $aud.Content -match '#900000001')
  # --- GitHub login redirects (real flow; the GitHub sign-in itself needs a browser and is not exercised here) ---
  function Redirect($path, $accept = $null) {
    # curl.exe: Windows PowerShell 5.1's Invoke-WebRequest cannot return a 302 it was told not to follow.
    $args2 = @('-s', '-i', '--max-redirs', '0')
    if ($accept) { $args2 += @('-H', "Accept: $accept") }
    $out = & curl.exe @args2 "$Base$path"
    $status = [int](($out | Select-Object -First 1) -replace '^HTTP/\S+\s+(\d+).*', '$1')
    $loc = ($out | Where-Object { $_ -match '^[Ll]ocation:' } | Select-Object -First 1) -replace '^[Ll]ocation:\s*', ''
    return @{ Status = $status; Location = ([string]$loc).Trim() }
  }
  $r1 = Redirect '/admin/pending' 'text/html'
  Check 'browser /admin/pending -> GitHub login' ($r1.Status -eq 302 -and $r1.Location -eq '/auth/github/login?mode=admin') "$($r1.Status) $($r1.Location)"
  # --- web app: home page, assets, security headers, host canonicalisation ---
  $homePage = Invoke-WebRequest "$Base/" -Headers @{ Accept = 'text/html' } -UseBasicParsing
  Check 'home is HTML' ($homePage.Headers['Content-Type'] -match 'text/html' -and $homePage.Content -match 'Sign in with GitHub')
  Check 'home has CSP + nosniff' ($homePage.Headers['Content-Security-Policy'] -match 'frame-ancestors ''none''' -and $homePage.Headers['X-Content-Type-Options'] -eq 'nosniff')
  $css = Invoke-WebRequest "$Base/assets/app.css" -UseBasicParsing
  Check 'app.css served with CSP' ($css.StatusCode -eq 200 -and $css.Headers['Content-Security-Policy'])
  $r3 = Redirect '/admin' 'text/html'
  Check 'browser /admin -> GitHub login' ($r3.Status -eq 302 -and $r3.Location -eq '/auth/github/login?mode=admin')
  $r4 = Redirect '/developer' 'text/html'
  Check 'unauthenticated /developer -> GitHub login' ($r4.Status -eq 302 -and $r4.Location -eq '/auth/github/login?mode=developer')
  $alt = $Base -replace 'localhost', '127.0.0.1'
  $out = & curl.exe -s -i --max-redirs 0 -H 'Accept: text/html' "$alt/developer?x=1"
  $loc = ($out | Where-Object { $_ -match '^[Ll]ocation:' } | Select-Object -First 1) -replace '^[Ll]ocation:\s*', ''
  Check '127.0.0.1 browser GET redirects to PUBLIC_BASE_URL' (([string]$loc).Trim() -eq "$Base/developer?x=1") "$loc"
  $nf = (& curl.exe -s -H 'Accept: text/html' "$Base/nope") -join "`n"
  Check 'HTML 404 page for browsers, JSON for API' ($nf -match 'Page not found' -and (Call GET /nope).Body -match '"error"')
  $r2 = Redirect '/auth/github/login?mode=admin'
  $loc = [string]$r2.Location
  Check 'github login -> github.com authorize' ($r2.Status -eq 302 -and $loc.StartsWith('https://github.com/login/oauth/authorize?')) "$($r2.Status)"
  Check 'authorize has client_id (value not shown)' ($loc -match '[?&]client_id=[^&]+')
  Check 'authorize redirect_uri correct' ($loc -match [regex]::Escape('redirect_uri=http%3A%2F%2Flocalhost%3A8787%2Fauth%2Fgithub%2Fcallback'))
  $ch = 'A' * 43
  Check 'cli_port 54321 accepted' ((Redirect "/auth/github/login?mode=developer&cli_port=54321&cli_challenge=$ch").Status -eq 302)
  foreach ($bad in '80', '65536', 'abc', '8080%2Fevil') { Check "cli_port $bad refused" ((Call GET "/auth/github/login?mode=developer&cli_port=$bad&cli_challenge=$ch").Status -eq 400) }
  Check 'cli token bogus code refused' ((Call POST /auth/cli/token @{ code = ('0' * 32); verifier = ('v' * 43) }).Status -eq 400)
  Check 'stub login page is gone' ((Call GET /auth/dev-login).Status -eq 404)
  Check 'unknown route 404' ((Call GET /internal/sign-csr).Status -eq 404)
  # The signing operations are NOT exposed by the public API Worker (only reachable through the service binding).
  Check 'internal sign route not public' ((Call POST /internal/sign-csr @{ csrPem = 'x' }).Status -eq 404)
  Check 'internal sign-blob not public' ((Call POST /internal/sign-blob @{ dataB64 = 'eA==' }).Status -eq 404)
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
if ($fail) { Write-Host "$fail check(s) FAILED"; exit 1 } else { Write-Host 'ALL SMOKE CHECKS PASSED'; exit 0 }
