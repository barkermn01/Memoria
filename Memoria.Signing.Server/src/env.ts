import type { SigningContainer } from "./container";

export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  SIGNING: DurableObjectNamespace<SigningContainer>;

  // wrangler.jsonc vars
  ENVIRONMENT: string;
  PUBLIC_BASE_URL: string;
  STAFF_GITHUB_LOGINS: string;

  // Secrets (.dev.vars locally; `wrangler secret put` in a real deployment)
  /** Read ONLY by SigningContainer (src/container.ts); the Worker's request handlers never touch it. */
  ISSUING_CA_KEY_B64: string;
  TURNSTILE_SECRET: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;

  /** STUB switch, local only. See src/devstub.ts. */
  DEV_STUB?: string;
}
