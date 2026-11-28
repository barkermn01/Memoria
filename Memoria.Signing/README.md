# Memoria.Signing

net48 class library (BouncyCastle.Cryptography 2.7.0) implementing the client side of the Memoria mod-signing PoC
(see `docs/mod-signing-handoff.md`). Algorithm: ECDSA P-256 with SHA-256 everywhere.

## Build and test

```powershell
dotnet build Memoria.Signing.sln
dotnet test  Memoria.Signing.sln      # needs Windows + signtool.exe (Windows SDK); override with MEMORIA_SIGNTOOL
```

The tests build a Root -> Issuing CA -> Staff CA -> Author chain (4 tiers), compile a small real .NET Framework DLL, sign it with the real
`signtool.exe`, and verify it. They add and remove entries in `CurrentUser\My` (author keys) and `CurrentUser\CA`
(Staff CA and Issuing CA public certs, only while signing). Nothing is ever added to a Root store.

## API

- `KeyAndCsr.GetOrCreateCsr` - key + PKCS#10 CSR (default `~/memoria.compiler.cert/private.key`, `cert.crt`; override with `CertPaths.In(dir)`).
- `KeyAndCsr.GenerateLocalDevCert` - offline self-signed dev cert (trusted only when `VerifyOptions.DeveloperMode`).
- `CertificateAcceptance.AcceptCertificate` - verifies the server bundle chains to the embedded Root and matches the local key, installs non-exportable into `CurrentUser\My`, writes a public-only `cert.crt`. No `.pfx` is produced.
- `Signer.SignDll` - `signtool sign /fd SHA256 /sha1 <thumbprint>`, chain embedded, no timestamp.
- `Verifier.VerifyDll` - returns `LoadDecision` (`Trusted`, `UntrustedLoadable`, `Refuse` plus a `DecisionCode` and reason).
- `ApiClient`, `CrlStore`, `RevocationRescan` - Worker HTTP plumbing, 24h CRL refresh with the 7 day stale rule, and the post-fetch rescan.
- `CliLogin` / `SessionStore` - `gh auth login`-style GitHub login for developers: loopback listener on `http://127.0.0.1:<random port>/`, browser to the server's `/auth/github/login?mode=developer&cli_port=..&cli_challenge=<S256>`, one-time code back on the loopback URL, then `ApiClient.RedeemCliCode(code, verifier)` returns the session token (never in a URL). `SessionStore` keeps it in `<cert dir>\session.json` (user-only ACL, ~8 h). The CLI exposes `login`, `logout` and `request` (logs in when there is no saved session; `--session-token` is a manual override). There is no stub login in the CLI.
- CLI `csr [--handle --email --org --out]` - creates/reuses the local key and writes the CSR PEM to a file (default `<cert dir>\memoria.csr.pem`) with no network call; upload it in the website. `accept --file <path>` installs a certificate bundle downloaded from the website (`CertificateAcceptance.AcceptCertificateFile`, same checks as `accept <id>`).
- `Blocklist` - signed flat DLL-hash blocklist (envelope format documented in `Blocklist.cs`).

## Load policy (Verifier)

| Situation | Verdict |
|---|---|
| Valid chain to Root, nothing revoked | Trusted |
| Self-signed dev cert, `DeveloperMode=true` | Trusted (`DevSigned`) |
| Unsigned; unknown root; broken chain; expired/not-yet-valid; Author CA:true; non-CA issuer | UntrustedLoadable (warn) |
| Revoked Author (`CertRevoked`), revoked Staff CA (`StaffCaRevoked`) or revoked Issuing CA (`IssuerRevoked`) (reason shown) | Refuse |
| Retired Staff CA (offboarding; not on any CRL) | Trusted |
| Authenticode hash on the blocklist | Refuse |
| Signed digest mismatch (tampered), bad signature, data after the certificate table, not a PE | Refuse |

Revocation is checked before validity windows, so a revoked and expired cert is reported as revoked. A missing or
unverifiable CRL adds a warning and never fails closed.

## Design notes

- PE hash: implemented in `PeFile.cs` (checksum, security directory entry and certificate table excluded; `DataDirectory[4]` is a file offset). `AuthenticodeExaminer` 0.4.0 (vcsjones) was evaluated and NOT used: it is a wrapper over the native `WinVerifyTrust` APIs (our trust decisions must not use Windows trust), and its nuspec carries no licence metadata. The hash is cross-checked in tests against `WinVerifyTrust` (test code only).
- signtool + ECDSA P-256: verified on this machine (exit 0, valid PKCS#7). signtool only embeds a chain it can build, so the Issuing CA public cert is staged in `CurrentUser\CA` during signing (`/ac` did not embed it). `VerifyOptions.Intermediates` lets the caller supply it when it was not embedded.
- No `X509Chain`: the chain is walked in `ChainValidator.cs` with BouncyCastle. `SignedCms.CheckSignature(verifySignatureOnly: true)` is used only to check the CMS signature value, not trust.
- Placeholder OID arc `1.3.6.1.4.1.99999.1` (see `MemoriaOids.cs`) is NOT registered and must be replaced.
- Which Root is trusted is decided at BUILD time and nowhere else (no server, flag or environment variable can change it): `dotnet build -p:MemoriaPki=Test` (default) embeds `Memoria.Signing.Server/pki/root.crt.pem` (the TEST Root from `tools/gen-test-pki.ps1`); `-p:MemoriaPki=Production -p:MemoriaServerUrl=<url>` embeds `Memoria.Signing.Server/pki/production/root.crt.pem` (from `tools/pki-ceremony.ps1`) and fails with a clear error if it is missing. `MemoriaTestRootPem` / `MemoriaProductionRootPem` override the paths. `EmbeddedRoot.PkiName` / `DefaultServerUrl` report the choice and the CLI prints it (`version`). After regenerating the TEST PKI, rebuild. `Memoria.Signing.Server/tools/build-cli-release.ps1` builds and zips the Production CLI for testers.
- Trust model (4 tiers): Author <- Staff CA (pathLen 0) <- Issuing CA (pathLen 1) <- Root (pathLen 2). A revoked Staff CA gives `StaffCaRevoked`; a retired one (no CRL entry) stays `Trusted`. The CRL set is the Root CRL, the Issuing CA CRL and one CRL per Staff CA (`crl/index.json` lists them).

## End-to-end test against the local server
`Memoria.Signing.Tests/E2E` is skipped unless `MEMORIA_SIGNING_E2E=1`. Run it with `Memoria.Signing.Server/scripts/run-e2e.ps1`
(starts `wrangler dev` in WSL2 as `dev-e2e`, runs `dotnet test --filter Category=E2E`, tears everything down). The test calls the HTTP API directly with the E2E-only login/mailbox stubs, which only exist in that mode; real GitHub login and Cloudflare Email Service (simulated locally) are covered by the manual guide `docs/mod-signing-manual-test.md`. See the server README for the flow and stubs.
## No .pfx
`AcceptCertificate` imports the key into `CurrentUser\My` as non-exportable via a transient in-memory PFX blob (never written to disk)
and signing uses `signtool /sha1 <thumbprint>`; only public certificates are written to `cert.crt`. Tests remove the store entries.