import { adminApprove, adminBlockAdd, adminBlockRemove, adminDeny, adminPending, adminRevoke } from "./admin";
import { devLogin, githubCallback, githubLogin } from "./auth";
import { getIssuingCrl, getRootCrl, getSignedBlocklist } from "./crl";
import { assertStubConfigSafe, devStubEnabled } from "./devstub";
import { stubMailKey } from "./email";
import type { Env } from "./env";
import { requestCertificate, requestStatus, submitCsr, verifyEmail } from "./requests";
import { HttpError, json, text } from "./util";

export { SigningContainer } from "./container";

const UUID = "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})";
const SERIAL = "([0-9A-Fa-f]{2,40})";

type Handler = (req: Request, env: Env, m: RegExpMatchArray) => Promise<Response> | Response;
const routes: Array<[string, RegExp, Handler]> = [];
const route = (method: string, pattern: string, h: Handler) => routes.push([method, new RegExp(`^${pattern}$`), h]);

route("GET", "/", () => text("Memoria signing PoC (TEST PKI). See /crl/root.crl, /crl/issuing.crl, /crl/dll-blocklist.json\n"));

// Auth
route("GET", "/auth/github/login", (r, e) => githubLogin(r, e));
route("GET", "/auth/github/callback", (r, e) => githubCallback(r, e));
route("POST", "/auth/dev-login", (r, e) => devLogin(r, e)); // STUB: dev-only OAuth bypass

// Developer CSR flow
route("POST", "/csr", (r, e) => submitCsr(r, e));
route("POST", `/csr/${UUID}/verify-email`, (r, e, m) => verifyEmail(r, e, m[1]));
route("GET", `/csr/${UUID}/status`, (_r, e, m) => requestStatus(e, m[1]));
route("GET", `/csr/${UUID}/certificate`, (_r, e, m) => requestCertificate(e, m[1]));

// Admin (GitHub login + staff allowlist)
route("GET", "/admin/pending", (r, e) => adminPending(r, e));
route("POST", "/admin/blocklist", (r, e) => adminBlockAdd(r, e));
route("POST", "/admin/blocklist/remove", (r, e) => adminBlockRemove(r, e));
route("POST", `/admin/certificates/${SERIAL}/revoke`, (r, e, m) => adminRevoke(r, e, m[1]));
route("POST", `/admin/${UUID}/approve`, (r, e, m) => adminApprove(r, e, m[1]));
route("POST", `/admin/${UUID}/deny`, (r, e, m) => adminDeny(r, e, m[1]));

// Published revocation data
route("GET", "/crl/root.crl", async (_r, e) => text(await getRootCrl(e), 200, "application/pkix-crl"));
route("GET", "/crl/issuing.crl", async (_r, e) => text(await getIssuingCrl(e), 200, "application/pkix-crl"));
route("GET", "/crl/dll-blocklist.json", async (_r, e) => text(await getSignedBlocklist(e), 200, "application/json"));

// STUB: lets the e2e test read the emailed code. Only exists when DEV_STUB=1 (+ ENVIRONMENT=development).
route("GET", "/dev/last-email", async (r, e) => {
  if (!devStubEnabled(e)) throw new HttpError(404, "Not found.");
  const to = new URL(r.url).searchParams.get("to") ?? "";
  const mails = JSON.parse((await e.KV.get(stubMailKey(to))) ?? "[]") as unknown[];
  return json({ to, mails });
});

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      assertStubConfigSafe(env);
      const path = new URL(req.url).pathname;
      for (const [method, re, handler] of routes) {
        if (method !== req.method) continue;
        const m = path.match(re);
        if (m) return await handler(req, env, m);
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error("unhandled error", e);
      return json({ error: "internal error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
