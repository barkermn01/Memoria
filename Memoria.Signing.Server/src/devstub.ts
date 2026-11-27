import type { Env } from "./env";
import { HttpError } from "./util";

/**
 * STUB GATE (local development only).
 *
 * DEV_STUB=1 enables two clearly-labelled stubs that replace real third-party integrations:
 *   - GitHub OAuth bypass:  POST /auth/dev-login           (instead of the real GitHub OAuth flow)
 *   - Email stub:           records mail in KV, GET /dev/last-email (instead of Resend)
 *
 * It can only come from .dev.vars (never wrangler.jsonc vars) and the Worker REFUSES TO SERVE ANY REQUEST
 * when DEV_STUB is set while ENVIRONMENT is anything other than "development". A production config sets
 * ENVIRONMENT="production", so the stubs cannot be enabled there.
 */
export function assertStubConfigSafe(env: Env): void {
  if (env.DEV_STUB && env.ENVIRONMENT !== "development") {
    throw new HttpError(500, "Refusing to serve: DEV_STUB is set but ENVIRONMENT is not 'development'.");
  }
}

export function devStubEnabled(env: Env): boolean {
  return env.DEV_STUB === "1" && env.ENVIRONMENT === "development";
}
