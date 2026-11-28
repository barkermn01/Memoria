# Memoria.Signing.Server (deployable PoC)

Cloudflare Worker + Cloudflare Container for the Memoria mod-signing PoC (see `docs/mod-signing-handoff.md`, section 8).
It runs locally under `wrangler dev` (top level of the two `wrangler.jsonc` files; the D1/KV ids there are placeholders for the local simulators) and is
deployed by YOU to your own Cloudflare account with the scripts in `tools/` (`env.production` in the same files). Start with `docs/mod-signing-deploy.md`.
Nothing in the repo deploys, logs in or creates cloud resources on its own.

## Tools (PowerShell; run by the user)

| Script | Purpose |
|---|---|
| `tools/gen-test-pki.ps1` | LOCAL test PKI: `Memoria TEST Root CA` + `Memoria TEST Issuing CA 1` + the staff-CA KEK, generated in the container image; writes `signing-worker/.dev.vars`. |
| `tools/pki-ceremony.ps1` | PRODUCTION key ceremony (Root offline + encrypted, Issuing CA 1, Root CRL, KEK). Refuses to overwrite without `-Force`. |
| `tools/root-sign-crl.ps1` | Rare: re-issue the Root CRL / revoke an Issuing CA with the offline Root key. |
| `tools/deploy-setup.ps1` | First-time Cloudflare setup (D1, KV, R2, remote migrations, secrets). Idempotent. Never logs in. |
| `tools/deploy.ps1` | Deploys the signing Worker, then the API Worker (`-DryRun` = `wrangler deploy --dry-run` only). |
| `tools/post-deploy-check.ps1 <url>` | Read-only checks of a deployed (or `-Local`) site. |
| `tools/build-cli-release.ps1 -ServerUrl <url>` | Builds the CLI with `MemoriaPki=Production` and zips it for testers into `dist/`. |

`env.production` (both Workers): `ENVIRONMENT=production`, no `DEV_STUB`/`E2E_STUB_EMAIL`, `PUBLIC_BASE_URL` (filled by `deploy.ps1` with `--var`), `PKI_BASE_URL=http://pki.memoria.modcdn.win`,
`BOOTSTRAP_ADMIN_GITHUB_IDS=[37368]`, `EMAIL_FROM`, real D1/KV/R2 ids (filled by `deploy-setup.ps1`), the `send_email` binding, and the signing Worker's container/Durable Object.
wrangler rejects `alias` inside an environment, so `deploy.ps1` selects the production PKI documents with `--alias memoria-pki:<repo>/pki/production/production-pki.ts`; a production Worker that bundles the
TEST PKI refuses to serve. Production secrets (`ISSUING_CA_KEY_B64`, `STAFF_CA_KEK_B64`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `TURNSTILE_SECRET`) are never in the repo: they are kept DPAPI-protected under
`%LOCALAPPDATA%\MemoriaSigning\secrets` and uploaded with `wrangler deploy --secrets-file` from a temp file that is deleted immediately.

- `src/` API Worker (`memoria-signing`), built on [Hono](https://hono.dev) with `hono/jsx` server-rendered pages (`src/ui/`: shared `Layout`, components, `styles.ts` served at `/assets/app.css`; `src/developer.tsx` and `src/adminweb.tsx` hold the web routes): API, Turnstile, GitHub OAuth, orchestration, developer and staff web UI. Never signs anything itself and has NO CA key, container or Durable Object; it calls the signer through the service binding `SIGNER`.
- `signing-worker/` internal signing Worker (`memoria-signing-ca`): owns the `SigningContainer` Durable Object and is the ONLY config with `ISSUING_CA_KEY_B64` and `STAFF_CA_KEK_B64` (`signing-worker/.dev.vars` locally, Worker secrets in production). `workers_dev=false`, no routes; fetch serves only the five internal POST operations. Staff CA private keys are generated in the container, sealed with AES-256-GCM under the KEK and stored only in the Durable Object.
- `container/` signing service image (Node + OpenSSL). Internal routes only, reachable solely through the
  signing Worker and the `SigningContainer` Durable Object allowlist: `/internal/validate-csr`, `/internal/create-staff-ca`, `/internal/sign-csr`, `/internal/generate-crl`,
  `/internal/sign-blob` (DLL blocklist signature).
- `migrations/0001_init.sql` the complete D1 base schema: developers (with `role` `user|staff|admin`), cert_requests, staff CAs and their two-person revocation proposals, certificates (with the issuing `staff_ca_serial`), revocations, `audit_log`, and the blocked developers / emails register. Every `*_by` column holds the numeric GitHub id; `*_login` columns are display-only snapshots. Future schema changes go in new numbered files (`0002_...sql`).
- R2 bucket `SAMPLES` (API Worker only, simulated locally by wrangler): uploaded source samples at `samples/<requestId>/<file>`, <= 5 MB, downloadable only by staff. Retention is an open question (handoff section 10).
- KV: published CRLs and signed blocklist, email codes (15 min TTL), OAuth state (10 min TTL), one-time CLI login codes (5 min TTL), sessions.
- `pki/` PUBLIC test Root/Issuing certs and the Root CRL. `keys/` (gitignored) holds the TEST private keys.

## Routes

Developer: `POST /csr`, `POST /csr/:id/verify-email`, `GET /csr/:id/status`, `GET /csr/:id/certificate`.
Web pages (HTML, Hono JSX): `GET /` home, `GET /assets/app.css`; developer (GitHub session): `GET /developer` dashboard, `GET|POST /developer/request` (CSR upload/paste + handles + source sample + Turnstile), `GET|POST /developer/requests/:id/verify` (+ `POST .../resend`), `GET /developer/requests/:id`, `GET /developer/requests/:id/certificate`, `GET /developer/certificates/:serial/download`, `GET /developer/session-token` (CLI `--session-token` override); staff: `GET /admin` dashboard, `/admin/pending`, `/admin/requests?status=&q=`, `/admin/requests/:id`, `/admin/requests/:id/source-sample`, `/admin/certificates?status=`, `/admin/blocklist`, `/admin/audit`. Browsers without a session are redirected to GitHub sign-in; API clients (no `Accept: text/html`) keep JSON errors. Security headers on every response: strict CSP (self + Turnstile + GitHub avatars), `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors 'none'`. Requests to a host other than `PUBLIC_BASE_URL` (e.g. `127.0.0.1`) are redirected to it, except requests carrying an `Authorization` header.
Admin (GitHub login + database role `staff` or `admin`, keyed by numeric GitHub id): `GET /admin/pending` (HTML for browsers, JSON otherwise),
`POST /admin/:id/approve`, `POST /admin/:id/deny`, `POST /admin/certificates/:serial/revoke`,
`POST /admin/blocklist`, `POST /admin/blocklist/remove`. Staff CAs: `GET /admin/staff-cas[/:serial[/propose-revoke]]`, `POST /admin/staff-cas/:serial/retire`,
`POST /admin/staff-cas/:serial/propose-revoke`, `POST /admin/staff-cas/proposals/:id/confirm|cancel` (two different people). Block register:
`GET /admin/blocked[/preview]`, `GET /admin/developers/:id`, `POST /admin/blocked/developer[/unblock]`, `POST /admin/blocked/email[/unblock]`. Admins only: `GET /admin/users`, `POST /admin/users/:id/role`.
Developer self-revocation: `GET|POST /developer/certificates/:serial/revoke` (browser form, or JSON with a bearer token from the CLI).
Published (DER, `application/pkix-cert` / `application/pkix-crl`, plus `.pem` / `.crl.pem` twins; served on `PKI_BASE_URL` over plain http with no redirect): `GET /pki/root.crt`, `/pki/issuing1.crt`,
`/pki/staff/<serial>.crt`, `/crl/root.crl`, `/crl/issuing.crl`, `/crl/staff/<serial>.crl`, `/crl/index.json` (which CRLs and certificates exist), `/crl/dll-blocklist.json`.
Developer downloads: full-chain PEM and a `.p7b` (`/developer/requests/:id/certificate[.p7b]`, `/developer/certificates/:serial/download[.p7b]`).
Auth (real GitHub login, GitHub App or OAuth App): `GET /auth/github/login?mode=admin|developer[&cli_port=&cli_challenge=]`,
`GET /auth/github/callback`, `POST /auth/cli/token` (CLI login: one-time code + PKCE verifier -> session token), `POST /auth/logout`,
`GET /auth/signed-out`. A browser without a session on `/admin/pending` is redirected to `/auth/github/login?mode=admin`; a GitHub
user whose database role is not `staff` or `admin` gets a 403 page naming their login and numeric id. CLI login: the CLI listens on
`http://127.0.0.1:<random port>/`, opens the browser with `cli_port` (integer 1024-65535 only) and an S256 `cli_challenge`; after GitHub,
the server redirects ONLY to `http://127.0.0.1:<port>/callback?code=<one-time code>` (never an arbitrary URL, never the token). The CLI
POSTs code + verifier; the code is single use, lives <= 5 minutes, and is burned even on a wrong verifier.
## GitHub login setup (required)
1. GitHub > Settings > Developer settings > GitHub Apps > New. Callback URL exactly `http://localhost:8787/auth/github/callback`; webhook off.
   (An OAuth App works too; the flow sends no `scope`, which GitHub Apps ignore anyway.)
2. Put the Client ID and a generated Client secret in `.dev.vars` as `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` (gitignored; never commit).
3. Roles are in the database. `BOOTSTRAP_ADMIN_GITHUB_IDS` in `wrangler.jsonc` `vars` (a JSON array of positive integers, `[37368]`; `(Invoke-RestMethod https://api.github.com/users/<login>).id` shows an id) only seeds an ADMIN the first time that person signs in; afterwards admins manage `user` / `staff` / `admin` on `/admin/users`. People are identified by numeric id, never by login; the login is only shown. The fixed E2E stub users (900000001, 900000002 staff, 900000003 admin) exist only in E2E stub mode.
4. For other people to sign in (production) the GitHub App must be made public: see `docs/mod-signing-deploy.md` section 6.
Without the client id/secret the login endpoints show a configuration error page (there is no fallback).
## Email: Cloudflare Email Service
`send_email` binding `EMAIL` (API Worker only; the signing Worker has none), sender from the `EMAIL_FROM` var (placeholder
`noreply@example.com`; in production its domain must be onboarded to Cloudflare Email Service). Product notes: beta; Free plan only sends to
verified destination addresses, arbitrary recipients need Workers Paid. Errors map from `E_SENDER_DOMAIN_NOT_AVAILABLE`,
`E_RECIPIENT_PLAN_RESTRICTED`, `E_RATE_LIMIT_EXCEEDED`. Under local `wrangler dev` (no `remote: true`, never enable it here) the binding is
simulated: the wrangler console prints `send_email binding called with MessageBuilder` plus paths of the saved text/html files, nothing is delivered.
Read the newest simulated email (with the code) from PowerShell: `.\scripts\last-email.ps1`

## Stubs (AUTOMATED E2E ONLY; real GitHub and Cloudflare email are the normal paths)
Both need `DEV_STUB=1` AND `E2E_STUB_EMAIL=1` AND `ENVIRONMENT=development`; the flags are passed only by `wsl-dev.sh dev-e2e`
(wrangler `--var`, used by `run-e2e.ps1`; also use it for `smoke.ps1`). They are never in `wrangler.jsonc` or `.dev.vars.example`, and the Worker refuses
every request if either is set while `ENVIRONMENT` is not `development`. A stray `DEV_STUB=1` in `.dev.vars` alone enables nothing.
- `POST /auth/dev-login {login,id}`: login bypass. The interactive stub login page no longer exists.
- `StubEmailSender` (KV) + `GET /dev/last-email?to=`: instead of the `EMAIL` binding.
- Turnstile: real siteverify call, but with Cloudflare's documented TEST secret (always passes).

## Running locally (Windows host)

Everything is started from PowerShell with the scripts below. They run wrangler inside WSL2 for you (via `wsl.exe` and
`scripts/wsl-dev.sh`); you never run the `.sh` yourself.

wrangler cannot run Containers in local dev on native Windows, so `wrangler dev` runs inside WSL2 (one session, two configs: `-c wrangler.jsonc -c signing-worker/wrangler.jsonc`; the API Worker is the primary on :8787, the signing Worker is reachable only via its service binding).
Prerequisites: Docker Desktop (WSL integration), WSL >= 3.0 (kernel 6.x: the 5.15 kernel lacks the `xt_socket`
netfilter match that the Containers egress sidecar needs), Node >= 22.12 in WSL via nvm (tested: v22.23.5).

```powershell
cd Memoria.Signing.Server
npm ci                                  # Windows install (typecheck/editor only)
npm test                                # key-isolation check + tsc + test:signing-worker + test:admin-ui + test:web-ui + test:pki-roles (real SQLite via node:sqlite)
node scripts/screenshots.mjs --cli <Cli.exe> --dll <dll> --out <dir>   # with -E2EStubs server: drives the whole web flow in a headless browser and saves screenshots (playwright)
powershell -File tools/gen-test-pki.ps1 # once: TEST Root + 1 Issuing CA generated INSIDE the container image, writes signing-worker/.dev.vars (never the API Worker's)
.\scripts\start-server.ps1              # install + migrate + run at http://localhost:8787 in this window (Ctrl+C stops; -SkipInstall on later starts)
.\scripts\last-email.ps1                # newest simulated email (verification codes)
.\scripts\stop-server.ps1               # stop (keeps local database)
.\scripts\reset-server.ps1              # stop and wipe local D1/KV/email state
# smoke.ps1 needs the E2E-only stubs: start with `.\scripts\start-server.ps1 -E2EStubs`, then in another window:
powershell -File scripts/smoke.ps1      # every route incl. container sign/CRL/blocklist and the GitHub login redirects, verified with OpenSSL
.\scripts\run-e2e.ps1                   # starts its own stub-mode server, runs the C# E2E test, then resets
```

## Key custody

Cloudflare Containers receive secrets only through the owning Worker's environment, so the container lives in its
own Worker. The API Worker (everything public: routes, admin UI, OAuth, D1/KV) has no `ISSUING_CA_KEY_B64` / `STAFF_CA_KEK_B64`, no
container and no Durable Object; it can only call five internal signing operations through a service binding, and it only ever names a staff CA by SERIAL.
The signing Worker holds the keys (Cloudflare Secrets in a real deployment, `signing-worker/.dev.vars` locally),
injects the Issuing CA key into the container at start (not baked into the image), seals each staff CA key with AES-256-GCM into its Durable Object
and injects it into a single request when that staffer's CA must sign, has no public routes (`workers_dev=false`,
`preview_urls=false`) and rejects anything except those five POST paths (and any caller-supplied `ca` / `keyPem`).
`npm run check:isolation` (part of `npm test`) fails if the key identifiers appear in the API Worker's config (top level AND `env.production`),
secrets files or sources, if the API Worker declares a container/DO, if the signing Worker gains routes,
workers.dev or preview URLs, if production private material is not gitignored, or if `env.production` could bundle the test PKI. The Root key is not given to any Worker or container: the
Root CRL is produced offline (`tools/gen-test-pki.ps1` for the test PKI, `tools/pki-ceremony.ps1` and `tools/root-sign-crl.ps1` for production).
## Placeholder OID

`1.3.6.1.4.1.99999.1` is NOT a registered Private Enterprise Number. It is used for the `MemoriaCert=v1` extension
(`.1`), the Nexus/GitHub/Discord subject attributes (`.2.1`-`.2.3`), the author handle (`.2.4`) and the staff CA's numeric GitHub id (`.2.5`) and must be replaced with a registered arc
(keep `container/server.mjs` and `Memoria.Signing/MemoriaOids.cs` in sync).

## End-to-end test
`scripts/run-e2e.ps1` starts `wrangler dev` in WSL2 (install, D1 migrate, `dev-e2e`), waits until `GET /crl/index.json` answers, builds
`Memoria.Signing.Cli` (the self-revocation scenario drives the real CLI), runs `dotnet test Memoria.Signing.sln --filter Category=E2E` with
`MEMORIA_SIGNING_E2E=1`, then stops wrangler/workerd, deletes the WSL copy's `.wrangler` simulator state and removes leftover signing containers.
Use `-NoStart` against an already running stack. Scenarios (`Memoria.Signing.Tests/E2E/EndToEndTests.cs`; each uses fresh GitHub ids and GUID
emails; fresh staffers are promoted by the stub admin 900000003 through `POST /admin/users/:id/role`):
1. Request -> email code (stub mailbox) -> approve (the approver's Staff CA is created and signs) -> `AcceptCertificate` (Author + Staff CA +
   Issuing CA against the embedded Root) -> `signtool` -> Trusted; tampered copy refused; unreachable server changes nothing; staff revoke ->
   CertRevoked; DLL-hash blocklist -> DllBlocklisted.
2. Two staffers (900000001, 900000002) approve one author each; A proposes revoking A's Staff CA, A cannot confirm (403), B confirms ->
   A's author StaffCaRevoked, B's author Trusted.
3. Retire a Staff CA -> its author stays Trusted; the owner's next approval creates a new Staff CA.
4. An admin promotes a user to staff; the new staffer approves and the author is Trusted; demoting removes access at once.
5. Block a developer with revoke-all -> pending request auto-denied, author CertRevoked, new CSR 403 with the reason; a blocked email stops
   a second account; unblock lets a new request through.
6. Self-revocation with the real CLI (`revoke --serial ... --reason keyCompromise --yes --session-token ...`) -> CertRevoked (other authors
   unaffected), another developer gets 403, same key re-request refused, `csr --new-key --yes` destroys the key and removes the old
   certificate, the new key is certified and Trusted.
Without `MEMORIA_SIGNING_E2E=1` the tests are skipped. Store entries (`CurrentUser\My`) and temp dirs are removed when each scenario ends.