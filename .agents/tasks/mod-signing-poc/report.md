# Memoria mod-signing PoC: final report

Branch `mod-signing-poc` (worktree d:\code\Memoria-signing-poc, base 4c296415). Local only, nothing pushed or deployed.

## What was built
- `Memoria.Signing` (net48, BouncyCastle.Cryptography 2.7.0): GenerateLocalDevCert, GetOrCreateCsr, ApiClient (SubmitCsr/SubmitEmailCode/PollStatus/FetchCertificate), CertificateAcceptance.AcceptCertificate, Signer.SignDll (signtool), PeFile/PeAuthenticode (own Authenticode PE hash + SignedCms extraction), Verifier.VerifyDll (hand-walked BouncyCastle chain to the embedded Root, validity, basicConstraints, per-tier CRLs, signed DLL-hash blocklist, DeveloperMode), CrlStore (24h refresh, 7-day stale rule, never fail closed), RevocationRescan.
- `Memoria.Signing.Tests`: 29 unit tests plus 1 e2e test (guarded by MEMORIA_SIGNING_E2E=1). `Memoria.Signing.sln` is separate from the main sln.
- `Memoria.Signing.Server`: API Worker (all Section 8 routes, Turnstile, GitHub OAuth, email via interface, admin UI with staff allowlist, D1 schema, KV for CRLs/codes/OAuth state); a separate internal signing Worker `signing-worker/` that owns the Cloudflare Container (Dockerfile with OpenSSL 3.5.9) and is the only holder of the Issuing CA key; test PKI (Root + one Issuing CA, ECDSA P-256, generated in a container; only public certs and CRL committed); scripts: gen-test-pki.ps1, smoke.ps1, check-key-isolation.mjs, wsl-dev.sh, run-e2e.ps1.
- READMEs in Memoria.Signing/ and Memoria.Signing.Server/.

## Test results
- `dotnet build Memoria.Signing.sln`: 0 warnings, 0 errors.
- `dotnet test Memoria.Signing.sln`: Passed 29, Failed 0, Skipped 1 (E2E, env not set), Total 30.
- `scripts/run-e2e.ps1` (wrangler 4.169.0 dev in WSL2 with D1, KV, service binding and the real Container): E2E 1/1 passed (6 s). Covers dev-login(STUB) -> CSR -> STUB email code -> verify -> staff approve (container signs) -> fetch cert -> AcceptCertificate -> signtool signs a real DLL -> VerifyDll Trusted -> tampered refused -> admin revoke -> Issuing CRL republished -> CrlStore refresh -> rescan Refuse (CertRevoked + reason) -> blocklist hash Refuse (DllBlocklisted).
- `scripts/smoke.ps1`: 39 PASS / 0 FAIL. `npm test`: key isolation OK, `tsc --noEmit` exit 0.
- Post-run: no wrangler/workerd processes, no signing containers, no Memoria entries in CurrentUser\My or CA, temp dirs removed.
- Repo check (`git diff 4c296415..HEAD`): no private keys, secrets or .pfx added. `Memoria.Patcher/memoria.key.pfx` already existed in the base. `keys/` and `.dev.vars` are untracked.

## Stubbed / not tested for real
- Turnstile: only Cloudflare's documented test keys; live not tested.
- GitHub OAuth: real flow implemented, but not exercised live. Tests use the labelled DEV_STUB dev-login, which refuses to serve unless ENVIRONMENT is "development".
- Resend: implemented behind the EmailSender interface, not tested live. Tests use a labelled recorder stub with a dev-only endpoint.
- Real Cloudflare deployment, Secrets store, and real Cloudflare Containers: not done (no deploy/login by design).
- The OID for `MemoriaCert=v1` is a PLACEHOLDER (1.3.6.1.4.1.99999.1.1) and must be replaced with a registered arc.

## Deviations
- wrangler dev runs in WSL2, not on Windows. wrangler 4.169.0 aborts on Windows with "Local development with containers is currently not supported on Windows". It is still the real Container binding, not `docker run`. WSL had to be updated to 3.0.5.0 (user did this), and Node 22 was used inside WSL.
- Key isolation split (review B, option approved by parent): the Issuing CA key lives only in a separate internal signing Worker; the API Worker calls it via service binding SIGNER and holds no key. Enforced by check-key-isolation.mjs.
- No component dropped or substituted.

## AuthenticodeExaminer decision
Not used. Version 0.4.0 wraps WinVerifyTrust (the thing we must not rely on for trust) and has no licence metadata on the package. The PE hash was implemented in PeFile.cs and cross-checked against WinVerifyTrust in tests.

## .pfx / cert-store import
signtool needs a key source. AcceptCertificate imports the author key and cert into CurrentUser\My as NON-EXPORTABLE using a transient in-memory PFX blob, which is never written to disk. SignDll then runs `signtool sign /fd SHA256 /sha1 <thumbprint>` with no timestamp. Only a public `cert.crt` is written. No user-visible .pfx exists. Tests remove the store entries. A preflight confirmed signtool 10.0.19041.0 signs with ECDSA P-256 (no RSA fallback).

## Open questions (handoff Section 10)
1. signtool without a .pfx: resolved in this PoC as above; needs product sign-off.
2. Behaviour when a rescan finds an installed mod revoked (auto-disable vs warn): OPEN. The PoC only returns Refuse with the reason.
3. Algorithm: ECDSA P-256 verified to work end to end with OpenSSL, BouncyCastle and signtool. Ed25519 not evaluated.
4. Privacy and retention policy for install reports and source samples: OPEN.
5. Greylist bot vs staffer identity; abuse-cascade enforcement location: OPEN.
6. Staff on/offboarding for per-staffer Issuing CAs: OPEN.
7. AuthenticodeExaminer suitability: answered above (rejected).
