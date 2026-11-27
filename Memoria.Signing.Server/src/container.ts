import { DurableObject } from "cloudflare:workers";
import issuingCertPem from "../pki/issuing.crt.pem";
import type { Env } from "./env";

const PORT = 8080;
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000;

/** The only container paths the Worker may reach. There is no generic pass-through. */
const ALLOWED = new Set([
  "GET /health",
  "POST /internal/validate-csr",
  "POST /internal/sign-csr",
  "POST /internal/generate-crl",
  "POST /internal/sign-blob",
]);

const b64 = (s: string) => btoa(s);

/**
 * Durable Object that owns the signing Container (OpenSSL service holding the Issuing CA key).
 *
 * KEY CUSTODY NOTE: Cloudflare Containers receive secrets only through the owning Worker's environment.
 * Here the Issuing CA key is read exclusively inside this class, only to inject it into the container as
 * an environment variable at start; no route handler, log line or response ever sees it. The key is not
 * part of the image. (Handoff section 2: "Worker never holds the CA key" is satisfied at the code level,
 * not at the platform-isolation level; see README "Key custody".)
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

    this.starting ??= this.startAndWaitForPort().finally(() => {
      this.starting = undefined;
    });
    await this.starting;

    url.protocol = "http:";
    url.host = "container";
    const forwarded = new Request(url, request);
    forwarded.headers.delete("host");
    return this.ctx.container!.getTcpPort(PORT).fetch(forwarded);
  }

  private async startAndWaitForPort(): Promise<void> {
    const container = this.ctx.container!;
    if (!container.running) {
      if (!this.env.ISSUING_CA_KEY_B64) throw new Error("ISSUING_CA_KEY_B64 is not configured (run tools/gen-test-pki.ps1).");
      container.start({
        image: container.images.base,
        instance: "lite",
        enableInternet: false,
        env: {
          ISSUING_CA_KEY_B64: this.env.ISSUING_CA_KEY_B64,
          ISSUING_CA_CERT_B64: b64(issuingCertPem),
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
