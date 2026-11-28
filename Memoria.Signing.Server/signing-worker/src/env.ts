import type { SigningContainer } from "./container";
/** Environment of the dedicated signing Worker. The ONLY config that holds the Issuing CA key and the staff CA key-encryption key. */
export interface SigningEnv {
  SIGNING: DurableObjectNamespace<SigningContainer>;
  /** Secret (.dev.vars locally; `wrangler secret put` in a real deployment). */
  ISSUING_CA_KEY_B64: string;
  /** Secret: 32 random bytes (base64), the AES-GCM key-encryption key for staff CA private keys. Never a var. */
  STAFF_CA_KEK_B64: string;
  /** Base URL baked into AIA / CDP extensions of every issued certificate (var). */
  PKI_BASE_URL: string;
  /** "production" in env.production. A production signing Worker refuses to start the container with the TEST PKI documents bundled. */
  ENVIRONMENT?: string;
}
