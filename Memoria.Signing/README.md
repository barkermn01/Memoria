# Memoria.Signing

net48 class library (BouncyCastle.Cryptography 2.7.0) implementing the client side of the Memoria mod-signing PoC
(see `docs/mod-signing-handoff.md`). Algorithm: ECDSA P-256 with SHA-256 everywhere.

## Build and test

```powershell
dotnet build Memoria.Signing.sln
dotnet test  Memoria.Signing.sln      # needs Windows + signtool.exe (Windows SDK); override with MEMORIA_SIGNTOOL
```

The tests build a Root -> Issuing CA -> Author chain, compile a small real .NET Framework DLL, sign it with the real
`signtool.exe`, and verify it. They add and remove entries in `CurrentUser\My` (author keys) and `CurrentUser\CA`
(Issuing CA public cert, only while signing). Nothing is ever added to a Root store.

## API

- `KeyAndCsr.GetOrCreateCsr` - key + PKCS#10 CSR (default `~/memoria.compiler.cert/private.key`, `cert.crt`; override with `CertPaths.In(dir)`).
- `KeyAndCsr.GenerateLocalDevCert` - offline self-signed dev cert (trusted only when `VerifyOptions.DeveloperMode`).
- `CertificateAcceptance.AcceptCertificate` - verifies the server bundle chains to the embedded Root and matches the local key, installs non-exportable into `CurrentUser\My`, writes a public-only `cert.crt`. No `.pfx` is produced.
- `Signer.SignDll` - `signtool sign /fd SHA256 /sha1 <thumbprint>`, chain embedded, no timestamp.
- `Verifier.VerifyDll` - returns `LoadDecision` (`Trusted`, `UntrustedLoadable`, `Refuse` plus a `DecisionCode` and reason).
- `ApiClient`, `CrlStore`, `RevocationRescan` - Worker HTTP plumbing, 24h CRL refresh with the 7 day stale rule, and the post-fetch rescan.
- `Blocklist` - signed flat DLL-hash blocklist (envelope format documented in `Blocklist.cs`).

## Load policy (Verifier)

| Situation | Verdict |
|---|---|
| Valid chain to Root, nothing revoked | Trusted |
| Self-signed dev cert, `DeveloperMode=true` | Trusted (`DevSigned`) |
| Unsigned; unknown root; broken chain; expired/not-yet-valid; Author CA:true; non-CA issuer | UntrustedLoadable (warn) |
| Revoked Author or Issuing CA (reason shown) | Refuse |
| Authenticode hash on the blocklist | Refuse |
| Signed digest mismatch (tampered), bad signature, data after the certificate table, not a PE | Refuse |

Revocation is checked before validity windows, so a revoked and expired cert is reported as revoked. A missing or
unverifiable CRL adds a warning and never fails closed.

## Design notes

- PE hash: implemented in `PeFile.cs` (checksum, security directory entry and certificate table excluded; `DataDirectory[4]` is a file offset). `AuthenticodeExaminer` 0.4.0 (vcsjones) was evaluated and NOT used: it is a wrapper over the native `WinVerifyTrust` APIs (our trust decisions must not use Windows trust), and its nuspec carries no licence metadata. The hash is cross-checked in tests against `WinVerifyTrust` (test code only).
- signtool + ECDSA P-256: verified on this machine (exit 0, valid PKCS#7). signtool only embeds a chain it can build, so the Issuing CA public cert is staged in `CurrentUser\CA` during signing (`/ac` did not embed it). `VerifyOptions.Intermediates` lets the caller supply it when it was not embedded.
- No `X509Chain`: the chain is walked in `ChainValidator.cs` with BouncyCastle. `SignedCms.CheckSignature(verifySignatureOnly: true)` is used only to check the CMS signature value, not trust.
- Placeholder OID arc `1.3.6.1.4.1.99999.1` (see `MemoriaOids.cs`) is NOT registered and must be replaced.
- `EmbeddedRoot.RootCertificatePem` is empty until Phase B embeds the generated test Root.
