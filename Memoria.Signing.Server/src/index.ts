import { Hono } from "hono";
import type { Context } from "hono";
import {
  adminApprove, adminBlockAdd, adminBlockDeveloper, adminBlockEmail, adminBlockRemove, adminCancelProposal, adminConfirmRevoke, adminDeny,
  adminProposeRevoke, adminRetireStaffCa, adminRevoke, adminSetRole, adminUnblockDeveloper, adminUnblockEmail,
} from "./admin";
import { adminWeb } from "./adminweb";
import type { AppEnv } from "./app";
import { cliToken, devLogin, getSession, githubCallback, githubLogin, logout, signedOutPage, userInfo } from "./auth";
import { developer } from "./developer";
import { assertPkiMatchesEnvironment, assertStubConfigSafe, e2eStubEnabled } from "./devstub";
import { stubMailKey } from "./email";
import { pki } from "./pki";
import { requestCertificate, requestStatus, submitCsr, verifyEmail } from "./requests";
import { parseBootstrapAdminIds } from "./staff";
import { errorResponse } from "./ui/errors";
import { renderHome } from "./ui/home";
import { APP_CSS } from "./ui/styles";
import { clearFlashCookie, HttpError, json, readFlash, wantsHtml } from "./util";

const app = new Hono<AppEnv>();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Content-Security-Policy. No inline script/style anywhere (styles come from /assets/app.css), so 'unsafe-inline' is never needed.
 * The only external origins: Cloudflare Turnstile (script, frame, connect) and GitHub avatars (img).
 */
const CSP_HTML =
  "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; style-src 'self'; " +
  "img-src 'self' https://avatars.githubusercontent.com data:; frame-src https://challenges.cloudflare.com; " +
  "connect-src 'self' https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const CSP_OTHER = "default-src 'none'; frame-ancestors 'none'";

// 1. Security headers on EVERY response (HTML, JSON, CSS, redirects, errors).
app.use("*", async (c, next) => {
  await next();
  const res = c.res;
  const html = (res.headers.get("content-type") ?? "").includes("text/html");
  const set = (h: Headers) => {
    h.set("x-content-type-options", "nosniff");
    h.set("referrer-policy", "same-origin");
    h.set("content-security-policy", html ? CSP_HTML : CSP_OTHER);
    if (html) h.set("x-frame-options", "DENY");
  };
  try {
    set(res.headers);
  } catch {
    // Immutable headers (e.g. Response.redirect): rebuild the response.
    const h = new Headers(res.headers);
    set(h);
    c.res = new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
});

// 2. Configuration guards: E2E stub gate and the bootstrap-admin list must be valid before anything is served.
app.use("*", async (c, next) => {
  assertStubConfigSafe(c.env);
  assertPkiMatchesEnvironment(c.env);
  parseBootstrapAdminIds(c.env);
  await next();
});

// 3. Host canonicalisation: every browser-style request lands on PUBLIC_BASE_URL (so the session cookie, the GitHub callback and
// the Origin checks all agree). Requests that carry an Authorization header (CLI / .NET ApiClient) are served as-is: a redirect
// would drop the bearer token, and the CLI's own loopback listener (127.0.0.1:<port>/callback) is a different server entirely.
app.use("*", async (c, next) => {
  const req = c.req.raw;
  const u = new URL(req.url);
  const base = new URL(c.env.PUBLIC_BASE_URL);
  // The PKI host (PKI_BASE_URL, e.g. http://pki.memoria.modcdn.win) serves /pki/* and /crl/* AS-IS over plain http: Windows fetches AIA / CDP
  // URLs with plain HTTP and a redirect to https or to the site host would break chain building. Every other path on it goes to the site.
  const pkiOrigin = new URL(c.env.PKI_BASE_URL).origin;
  if (u.origin === pkiOrigin && pkiOrigin !== base.origin && (u.pathname.startsWith("/pki/") || u.pathname.startsWith("/crl/"))) {
    await next();
    return;
  }
  if (u.origin !== base.origin && (u.origin === pkiOrigin || !req.headers.get("authorization"))) {
    const safe = req.method === "GET" || req.method === "HEAD";
    if (safe || wantsHtml(req)) {
      return new Response(null, {
        status: safe ? 302 : 308,
        headers: { location: c.env.PUBLIC_BASE_URL.replace(/\/+$/, "") + u.pathname + u.search, "cache-control": "no-store" },
      });
    }
  }
  await next();
});

// 4. Session + flash message for this request.
app.use("*", async (c, next) => {
  const req = c.req.raw;
  const path = new URL(req.url).pathname;
  const plain = path.startsWith("/assets/") || path.startsWith("/crl/") || path.startsWith("/pki/");
  const session = plain ? null : await getSession(req, c.env);
  c.set("session", session);
  c.set("user", session ? await userInfo(c.env, session) : null);
  const flash = plain ? null : readFlash(req);
  c.set("flash", flash);
  await next();
  if (flash && (c.res.headers.get("content-type") ?? "").includes("text/html")) c.res.headers.append("set-cookie", clearFlashCookie());
});

// ---- errors: HTML for browsers (Accept: text/html), JSON for API clients ----------------------------------------------------
function fail(c: Context<AppEnv>, status: number, message: string): Response {
  if (wantsHtml(c.req.raw)) return errorResponse(status, message, c.get("user") ?? null);
  return json({ error: message }, status);
}
app.onError((err, c) => {
  if (err instanceof HttpError) return fail(c, err.status, err.message);
  console.error("unhandled error", err);
  return fail(c, 500, wantsHtml(c.req.raw) ? "An unexpected error occurred. Please try again." : "internal error");
});
app.notFound((c) => fail(c, 404, wantsHtml(c.req.raw) ? "That page does not exist." : "not found"));

// ---- public pages -----------------------------------------------------------------------------------------------------------
app.get("/", (c) => renderHome(c));
app.get("/assets/app.css", () => new Response(APP_CSS, { headers: { "content-type": "text/css; charset=utf-8", "cache-control": "public, max-age=300" } }));

// ---- Auth ----------------------------------------------------------------------------------------------------------------------
app.get("/auth/github/login", (c) => githubLogin(c.req.raw, c.env));
app.get("/auth/github/callback", (c) => githubCallback(c.req.raw, c.env));
app.post("/auth/cli/token", (c) => cliToken(c.req.raw, c.env)); // CLI login: one-time code + PKCE verifier -> session token
app.post("/auth/logout", (c) => logout(c.req.raw, c.env));
app.get("/auth/signed-out", () => signedOutPage());
app.post("/auth/dev-login", (c) => devLogin(c.req.raw, c.env)); // STUB: AUTOMATED E2E ONLY (DEV_STUB=1 + E2E_STUB_EMAIL=1), not real GitHub auth

// ---- Developer CSR flow (JSON API; unchanged contract) ---------------------------------------------------------------------
app.post("/csr", (c) => submitCsr(c.req.raw, c.env));
const withId = (c: Context<AppEnv>) => {
  const id = c.req.param("id") ?? "";
  return UUID_RE.test(id) ? id : null;
};
app.post("/csr/:id/verify-email", (c) => { const id = withId(c); return id ? verifyEmail(c.req.raw, c.env, id) : c.notFound(); });
app.get("/csr/:id/status", (c) => { const id = withId(c); return id ? requestStatus(c.env, id) : c.notFound(); });
app.get("/csr/:id/certificate", (c) => { const id = withId(c); return id ? requestCertificate(c.env, id) : c.notFound(); });

// ---- Developer web UI ------------------------------------------------------------------------------------------------------------
app.route("/developer", developer);

// ---- Admin: GET pages (GitHub login + DB role) and the POST endpoints the forms and tests use ------------------------------
app.route("/admin", adminWeb);
app.post("/admin/blocklist", (c) => adminBlockAdd(c.req.raw, c.env));
app.post("/admin/blocklist/remove", (c) => adminBlockRemove(c.req.raw, c.env));
app.post("/admin/certificates/:serial/revoke", (c) => adminRevoke(c.req.raw, c.env, c.req.param("serial")));
app.post("/admin/staff-cas/:serial/retire", (c) => adminRetireStaffCa(c.req.raw, c.env, c.req.param("serial")));
app.post("/admin/staff-cas/:serial/propose-revoke", (c) => adminProposeRevoke(c.req.raw, c.env, c.req.param("serial")));
app.post("/admin/staff-cas/proposals/:id/confirm", (c) => { const id = withId(c); return id ? adminConfirmRevoke(c.req.raw, c.env, id) : c.notFound(); });
app.post("/admin/staff-cas/proposals/:id/cancel", (c) => { const id = withId(c); return id ? adminCancelProposal(c.req.raw, c.env, id) : c.notFound(); });
app.post("/admin/users/:id/role", (c) => adminSetRole(c.req.raw, c.env, c.req.param("id")));
app.post("/admin/blocked/developer", (c) => adminBlockDeveloper(c.req.raw, c.env));
app.post("/admin/blocked/developer/unblock", (c) => adminUnblockDeveloper(c.req.raw, c.env));
app.post("/admin/blocked/email", (c) => adminBlockEmail(c.req.raw, c.env));
app.post("/admin/blocked/email/unblock", (c) => adminUnblockEmail(c.req.raw, c.env));
app.post("/admin/:id/approve", (c) => { const id = withId(c); return id ? adminApprove(c.req.raw, c.env, id) : c.notFound(); });
app.post("/admin/:id/deny", (c) => { const id = withId(c); return id ? adminDeny(c.req.raw, c.env, id) : c.notFound(); });

// ---- Published revocation data -----------------------------------------------------------------------------------------------
app.route("/", pki); // /pki/*.crt, /crl/*.crl (+ .pem twins), /crl/index.json, /crl/dll-blocklist.json

// STUB: lets the automated e2e test read the emailed code. Only exists when DEV_STUB=1 + E2E_STUB_EMAIL=1 (+ ENVIRONMENT=development).
app.get("/dev/last-email", async (c) => {
  if (!e2eStubEnabled(c.env)) throw new HttpError(404, "Not found.");
  const to = new URL(c.req.url).searchParams.get("to") ?? "";
  const mails = JSON.parse((await c.env.KV.get(stubMailKey(to))) ?? "[]") as unknown[];
  return json({ to, mails });
});

export default app;
