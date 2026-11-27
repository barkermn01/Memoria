import type { SigningContainer } from "./container";

/** Environment of the dedicated signing Worker. The ONLY config that holds the Issuing CA key. */
export interface SigningEnv {
  SIGNING: DurableObjectNamespace<SigningContainer>;
  /** Secret (.dev.vars locally; `wrangler secret put` in a real deployment). */
  ISSUING_CA_KEY_B64: string;
}
