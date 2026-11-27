# Memoria.Signing.Server (local PoC)

Cloudflare Worker + Cloudflare Container for the Memoria mod-signing PoC (see `docs/mod-signing-handoff.md`, section 8).
LOCAL ONLY: never run `wrangler deploy` or `wrangler login`; the D1/KV ids in `wrangler.jsonc` are placeholders.

- `src/` Worker: API, Turnstile, GitHub OAuth, orchestration, Worker-rendered admin UI. Never signs anything itself.
- `container/` signing service image (Node + OpenSSL). Internal routes only, reachable solely through the
  `SigningContainer` Durable Object allowlist: `/internal/validate-csr`, `/internal/sign-csr`, `/internal/generate-crl`,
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

wrangler cannot run Containers in local dev on native Windows, so `wrangler dev` runs inside WSL2.
Prerequisites: Docker Desktop (WSL integration), WSL >= 3.0 (kernel 6.x: the 5.15 kernel lacks the `xt_socket`
netfilter match that the Containers egress sidecar needs), Node >= 22.12 in WSL via nvm (tested: v22.23.5).

```powershell
cd Memoria.Signing.Server
npm ci                                  # Windows install (typecheck/editor only)
npx tsc --noEmit
powershell -File tools/gen-test-pki.ps1 # once: Root + 1 Issuing CA generated INSIDE the container image, writes .dev.vars
$s = '/mnt/d/code/Memoria-signing-poc/Memoria.Signing.Server/scripts/wsl-dev.sh'
wsl -d Ubuntu -- bash $s install
wsl -d Ubuntu -- bash $s migrate
wsl -d Ubuntu -- bash $s dev            # http://localhost:8787 from Windows
powershell -File scripts/smoke.ps1      # every route incl. container sign/CRL/blocklist, verified with OpenSSL
```

## Key custody (PoC caveat)

Cloudflare Containers receive secrets only through the owning Worker's environment. The Issuing CA key
(`ISSUING_CA_KEY_B64`) is read only inside `SigningContainer` (`src/container.ts`) to inject it into the container at
start; no route handler, log or response touches it, and it is not baked into the image. So "the Worker never holds
the CA key" holds at the code level, not as platform isolation. The Root key is not given to the Worker or the
container at all: the Root CRL is produced once by `tools/gen-test-pki.ps1`.

## Placeholder OID

`1.3.6.1.4.1.99999.1` is NOT a registered Private Enterprise Number. It is used for the `MemoriaCert=v1` extension
(`.1`) and the Nexus/GitHub/Discord subject attributes (`.2.1`-`.2.3`) and must be replaced with a registered arc
(keep `container/server.mjs` and `Memoria.Signing/MemoriaOids.cs` in sync).
