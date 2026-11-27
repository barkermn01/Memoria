# Memoria.Signing.Server (local PoC)

Cloudflare Worker + Cloudflare Container for the Memoria mod-signing PoC (see `docs/mod-signing-handoff.md`, section 8).
LOCAL ONLY: never run `wrangler deploy` or `wrangler login`; the D1/KV ids in `wrangler.jsonc` are placeholders.

- `src/` API Worker (`memoria-signing`): API, Turnstile, GitHub OAuth, orchestration, Worker-rendered admin UI. Never signs anything itself and has NO CA key, container or Durable Object; it calls the signer through the service binding `SIGNER`.
- `signing-worker/` internal signing Worker (`memoria-signing-ca`): owns the `SigningContainer` Durable Object and is the ONLY config with `ISSUING_CA_KEY_B64` (`signing-worker/.dev.vars`). `workers_dev=false`, no routes; fetch serves only the four internal POST operations.
- `container/` signing service image (Node + OpenSSL). Internal routes only, reachable solely through the
  signing Worker and the `SigningContainer` Durable Object allowlist: `/internal/validate-csr`, `/internal/sign-csr`, `/internal/generate-crl`,
  `/internal/sign-blob` (DLL blocklist signature).
- `migrations/0001_init.sql` D1 schema: developers, cert_requests, certificates, revocations.
- KV: published CRLs and signed blocklist, email codes (15 min TTL), OAuth state (10 min TTL), sessions.
- `pki/` PUBLIC test Root/Issuing certs and the Root CRL. `keys/` (gitignored) holds the TEST private keys.

## Routes

Developer: `POST /csr`, `POST /csr/:id/verify-email`, `GET /csr/:id/status`, `GET /csr/:id/certificate`.
Admin (GitHub login + `STAFF_GITHUB_LOGINS` allowlist): `GET /admin/pending` (HTML for browsers, JSON otherwise),
`POST /admin/:id/approve`, `POST /admin/:id/deny`, `POST /admin/certificates/:serial/revoke`,
`POST /admin/blocklist`, `POST /admin/blocklist/remove`.
Published: `GET /crl/root.crl`, `GET /crl/issuing.crl`, `GET /crl/dll-blocklist.json`.
Auth: `GET /auth/github/login`, `GET /auth/github/callback` (real OAuth; state in KV).

## Stubs (NOT tested for real)

All gated by `DEV_STUB=1` from `.dev.vars`; the Worker refuses every request if `DEV_STUB` is set while
`ENVIRONMENT` is not `development`.
- GitHub OAuth bypass: `POST /auth/dev-login {login,id}`. The real OAuth flow is implemented but untested live.
- Email: `StubEmailSender` records mail in KV, readable via `GET /dev/last-email?to=`. `ResendEmailSender` is untested live.
- Turnstile: real siteverify call, but with Cloudflare's documented TEST secret (always passes).

## Running locally (Windows host)

wrangler cannot run Containers in local dev on native Windows, so `wrangler dev` runs inside WSL2 (one session, two configs: `-c wrangler.jsonc -c signing-worker/wrangler.jsonc`; the API Worker is the primary on :8787, the signing Worker is reachable only via its service binding).
Prerequisites: Docker Desktop (WSL integration), WSL >= 3.0 (kernel 6.x: the 5.15 kernel lacks the `xt_socket`
netfilter match that the Containers egress sidecar needs), Node >= 22.12 in WSL via nvm (tested: v22.23.5).

```powershell
cd Memoria.Signing.Server
npm ci                                  # Windows install (typecheck/editor only)
npm test                                # key-isolation check + tsc --noEmit
powershell -File tools/gen-test-pki.ps1 # once: Root + 1 Issuing CA generated INSIDE the container image, writes .dev.vars
$s = '/mnt/d/code/Memoria-signing-poc/Memoria.Signing.Server/scripts/wsl-dev.sh'
wsl -d Ubuntu -- bash $s install
wsl -d Ubuntu -- bash $s migrate
wsl -d Ubuntu -- bash $s dev            # http://localhost:8787 from Windows
powershell -File scripts/smoke.ps1      # every route incl. container sign/CRL/blocklist, verified with OpenSSL
```

## Key custody

Cloudflare Containers receive secrets only through the owning Worker's environment, so the container lives in its
own Worker. The API Worker (everything public: routes, admin UI, OAuth, D1/KV) has no `ISSUING_CA_KEY_B64`, no
container and no Durable Object; it can only call four internal signing operations through a service binding.
The signing Worker holds the key (Cloudflare Secret in a real deployment, `signing-worker/.dev.vars` locally),
injects it into the container at start (not baked into the image), has no public routes (`workers_dev=false`,
`preview_urls=false`) and rejects anything except those four POST paths.
`npm run check:isolation` (part of `npm test`) fails if the key identifier appears in the API Worker's config,
secrets files or sources, if the API Worker declares a container/DO, or if the signing Worker gains routes,
workers.dev or preview URLs. The Root key is not given to any Worker or container: the Root CRL is produced once by
`tools/gen-test-pki.ps1`.
## Placeholder OID

`1.3.6.1.4.1.99999.1` is NOT a registered Private Enterprise Number. It is used for the `MemoriaCert=v1` extension
(`.1`) and the Nexus/GitHub/Discord subject attributes (`.2.1`-`.2.3`) and must be replaced with a registered arc
(keep `container/server.mjs` and `Memoria.Signing/MemoriaOids.cs` in sync).

## End-to-end test
`scripts/run-e2e.ps1` starts `wrangler dev` in WSL2 (install, D1 migrate, dev), waits until `GET /crl/root.crl` answers, runs
`dotnet test Memoria.Signing.sln --filter Category=E2E` with `MEMORIA_SIGNING_E2E=1`, then stops wrangler/workerd, deletes the
WSL copy's `.wrangler` simulator state and removes leftover signing containers. Use `-NoStart` against an already running stack.
Flow (`Memoria.Signing.Tests/E2E/EndToEndTests.cs`): dev-login (STUB) -> CSR -> email code from the STUB mailbox -> verify ->
staff approve (container signs) -> fetch certificate -> `AcceptCertificate` against the embedded Root -> `signtool` signs a
real compiled DLL -> `VerifyDll` Trusted -> tampered copy refused -> unreachable server changes nothing -> admin revoke ->
Issuing CRL republished -> client `CrlStore.Refresh` -> `RevocationRescan` returns Refuse (CertRevoked, with reason) ->
DLL-hash blocklist add -> Refuse (DllBlocklisted). Without `MEMORIA_SIGNING_E2E=1` the test is skipped. Store entries
(`CurrentUser\My`) and temp dirs are removed in `finally`.