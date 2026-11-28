import { pkiKind } from "memoria-pki";
import type { Env } from "./env";
import { HttpError } from "./util";
/**
 * STUB GATE (local development / automated E2E only).
 *
 * Real GitHub login and Cloudflare Email Service are the only interactive paths. Two clearly-labelled stubs exist
 * solely so the automated end-to-end test (scripts/run-e2e.ps1) can run without a browser or a mailbox:
 *   - POST /auth/dev-login   (GitHub login bypass)       needs DEV_STUB=1 AND E2E_STUB_EMAIL=1, ENVIRONMENT=development
 *   - StubEmailSender + GET /dev/last-email (records mail in KV instead of calling the EMAIL binding)
 *                                                         needs DEV_STUB=1 AND E2E_STUB_EMAIL=1, ENVIRONMENT=development
 *
 * Both flags are passed only by `wsl-dev.sh dev-e2e` (wrangler `--var`); they are never in wrangler.jsonc vars or
 * .dev.vars.example. The Worker REFUSES TO SERVE ANY REQUEST when either flag is set while ENVIRONMENT is anything
 * other than "development". A production config sets ENVIRONMENT="production", so the stubs cannot be enabled there.
 */
export const E2E_STUB_USERS: Record<string, { login: string; role: "user" | "staff" | "admin" }> = {
  // Fixed identities of the automated E2E (and the second/third staffer for local manual testing). Seeded into developers.role by
  // devLogin ONLY when the E2E stubs are enabled; they do not exist in production, where roles come from /admin/users.
  "900000001": { login: "memoria-staff-dev", role: "staff" },
  "900000002": { login: "memoria-staff-dev-2", role: "staff" },
  "900000003": { login: "memoria-admin-dev", role: "admin" },
};
export function assertStubConfigSafe(env: Env): void {
  if ((env.DEV_STUB || env.E2E_STUB_EMAIL) && env.ENVIRONMENT !== "development") {
    throw new HttpError(500, "Refusing to serve: DEV_STUB / E2E_STUB_EMAIL is set but ENVIRONMENT is not 'development'.");
  }
}
/**
 * Fail closed: a production Worker must carry the PRODUCTION PKI documents. wrangler only allows `alias` at the top level, so the production
 * documents are selected with `--alias` by tools/deploy.ps1; a bare `wrangler deploy --env production` would otherwise bundle the TEST Root.
 */
export function assertPkiMatchesEnvironment(env: Env): void {
  if (env.ENVIRONMENT === "production" && pkiKind !== "production") {
    throw new HttpError(500, "Refusing to serve: this production deployment bundles the TEST PKI. Deploy with tools\\deploy.ps1 (it passes --alias memoria-pki:./pki/production/production-pki.ts).");
  }
}
export function devStubEnabled(env: Env): boolean {
  return env.DEV_STUB === "1" && env.ENVIRONMENT === "development";
}
/** The E2E stubs (dev-login, stub mailbox) are active only when DEV_STUB=1 AND the explicit E2E flag is set. */
export function e2eStubEnabled(env: Env): boolean {
  return devStubEnabled(env) && env.E2E_STUB_EMAIL === "1";
}
