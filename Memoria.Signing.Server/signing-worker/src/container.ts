import { DurableObject } from "cloudflare:workers";
import { issuingCertPem, pkiKind } from "memoria-pki";
import type { SigningEnv as Env } from "./env";
import { finish, OpError, prepare } from "./ops";

const PORT = 8080;
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000;

/** The only container paths the Worker may reach. There is no generic pass-through. */
const ALLOWED = new Set([
  "GET /health",
  "POST /internal/validate-csr",
  "POST /internal/create-staff-ca",
  "POST /internal/sign-csr",
  "POST /internal/generate-crl",
  "POST /internal/sign-blob",
]);

const b64 = (s: string) => btoa(s);
const jsonError = (status: number, error: string) => Response.json({ error }, { status });

/**
 * Durable Object that owns the signing Container (OpenSSL service holding the Issuing CA key) AND the sealed store of staff CA keys.
 *
 * KEY CUSTODY: Cloudflare Containers receive secrets only through the owning Worker's environment, so this
 * class lives in a dedicated signing Worker (signing-worker/) that is the ONLY config with ISSUING_CA_KEY_B64 and STAFF_CA_KEK_B64.
 * That Worker has no public routes and is reached only through the API Worker's service binding. The Issuing CA key is
 * injected into the container as an environment variable at start and is not part of the image.
 * Staff CA keys are generated inside the container, sealed here with AES-256-GCM under STAFF_CA_KEK_B64 into this object's
 * storage (the container disk is ephemeral and is never the store) and injected into a single request when a staffer's CA must sign.
 */
export class SigningContainer extends DurableObject<Env> {
  private starting: Promise<void> | undefined;
  private monitoring: Promise<void> | undefined;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const container = ctx.container;
    if (container?.running) {
      void ctx.blockConcurrencyWhile(() => container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS));
      this.observeExit();
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (!ALLOWED.has(`${request.method} ${url.pathname}`)) return new Response("not found", { status: 404 });
    const isPost = request.method === "POST";

    try {
      let payload: string | undefined;
      if (isPost) {
        let parsed: unknown;
        try {
          parsed = await request.json();
        } catch {
          return jsonError(400, "Invalid JSON.");
        }
        payload = JSON.stringify(await prepare(url.pathname, parsed, this.ctx.storage, this.env));
      }

      this.starting ??= this.startAndWaitForPort().finally(() => {
        this.starting = undefined;
      });
      await this.starting;

      const target = new URL(url);
      target.protocol = "http:";
      target.host = "container";
      const res = await this.ctx.container!.getTcpPort(PORT).fetch(
        new Request(target, { method: request.method, headers: isPost ? { "content-type": "application/json" } : undefined, body: payload }),
      );
      if (!isPost || !res.ok) return res;
      const out = await finish(url.pathname, await res.json(), this.ctx.storage, this.env);
      return Response.json(out);
    } catch (e) {
      if (e instanceof OpError) return jsonError(e.status, e.message);
      console.error("signing operation failed:", e instanceof Error ? e.message : "unknown error");
      return jsonError(500, "signing operation failed");
    }
  }

  private async startAndWaitForPort(): Promise<void> {
    const container = this.ctx.container!;
    if (!container.running) {
      if (this.env.ENVIRONMENT === "production" && pkiKind !== "production") {
        // wrangler allows `alias` only at the top level: tools/deploy.ps1 selects the production PKI documents with --alias. Fail closed otherwise.
        throw new Error("Production signing Worker bundles the TEST PKI documents: deploy with tools\\deploy.ps1.");
      }
      if (!this.env.ISSUING_CA_KEY_B64) throw new Error("ISSUING_CA_KEY_B64 is not configured (run tools/gen-test-pki.ps1).");
      container.start({
        image: container.images.base,
        instance: "lite",
        enableInternet: false,
        env: {
          ISSUING_CA_KEY_B64: this.env.ISSUING_CA_KEY_B64,
          ISSUING_CA_CERT_B64: b64(issuingCertPem),
          PKI_BASE_URL: this.env.PKI_BASE_URL,
        },
      });
    }
    this.observeExit();
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);

    const port = container.getTcpPort(PORT);
    for (let attempt = 0; attempt < 150; attempt++) {
      try {
        const response = await port.fetch("http://container/health", { signal: AbortSignal.timeout(1000) });
        await response.body?.cancel();
        if (response.ok) return;
      } catch {
        // not listening yet
      }
      await scheduler.wait(200);
    }
    throw new Error("Signing container did not become ready on port 8080");
  }

  private observeExit(): void {
    if (this.monitoring) return;
    this.monitoring = this.ctx
      .container!.monitor()
      .then(() => console.log("signing container exited"))
      .catch((error: unknown) => console.error("signing container failed:", error))
      .finally(() => {
        this.monitoring = undefined;
      });
    this.ctx.waitUntil(this.monitoring);
  }
}
