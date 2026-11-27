export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  /** Service binding to the internal signing Worker (signing-worker/), which alone holds the Issuing CA key. */
  SIGNER: Fetcher;

  // wrangler.jsonc vars
  ENVIRONMENT: string;
  PUBLIC_BASE_URL: string;
  STAFF_GITHUB_LOGINS: string;

  // Secrets (.dev.vars locally; `wrangler secret put` in a real deployment)
  TURNSTILE_SECRET: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;

  /** STUB switch, local only. See src/devstub.ts. */
  DEV_STUB?: string;
}
