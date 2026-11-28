export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  /** Service binding to the internal signing Worker (signing-worker/), which alone holds the Issuing CA key. */
  SIGNER: Fetcher;
  /** Cloudflare Email Service `send_email` binding. API Worker only (never the signing Worker). Simulated under local `wrangler dev`. */
  EMAIL: SendEmail;
  /** R2 bucket for uploaded source samples (staff-only). API Worker only. */
  SAMPLES: R2Bucket;
  // wrangler.jsonc vars
  ENVIRONMENT: string;
  PUBLIC_BASE_URL: string;
  /** JSON array of positive integers: numeric GitHub ids seeded as admins on their first sign-in. The database is authoritative afterwards (src/staff.ts). */
  BOOTSTRAP_ADMIN_GITHUB_IDS: unknown;
  /** Base URL baked into AIA / CDP extensions; also the PKI host the Worker serves /pki and /crl on over plain http. */
  PKI_BASE_URL: string;
  /** Turnstile site key (public). */
  TURNSTILE_SITE_KEY: string;
  /** Sender address ("addr@domain" or "Name <addr@domain>"). In production its domain must be onboarded to Cloudflare Email Service. */
  EMAIL_FROM: string;
  // Secrets (.dev.vars locally; `wrangler secret put` in a real deployment)
  TURNSTILE_SECRET: string;
  /** GitHub App (or OAuth App) client id / secret for the user login flow. */
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  /** STUB switches, local E2E only (passed by `wsl-dev.sh dev-e2e`). See src/devstub.ts. */
  DEV_STUB?: string;
  E2E_STUB_EMAIL?: string;
}
