import type { SigningEnv } from "./env";

export { SigningContainer } from "./container";

/** The only operations this Worker serves. Anything else is rejected. */
const OPERATIONS = new Set([
  "/internal/validate-csr",
  "/internal/create-staff-ca",
  "/internal/sign-csr",
  "/internal/generate-crl",
  "/internal/sign-blob",
]);

/**
 * Internal signing Worker. Holds ISSUING_CA_KEY_B64 (via the SigningContainer DO) and has NO public
 * exposure: workers_dev=false, no routes, no custom domain. The API Worker reaches it only through a
 * service binding (SIGNER). Even so, fetch serves nothing but the four internal POST operations.
 */
export default {
  async fetch(req: Request, env: SigningEnv): Promise<Response> {
    const url = new URL(req.url);
    if (req.method !== "POST" || !OPERATIONS.has(url.pathname)) {
      return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers: { "content-type": "application/json" } });
    }
    return env.SIGNING.getByName("issuing-ca-1").fetch(req);
  },
} satisfies ExportedHandler<SigningEnv>;
