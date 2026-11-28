// Tests for the GitHub login flow (admin UI + CLI), the admin pages, and the email senders. Run: npm run test:admin-ui
// Bundles src/index.ts + src/auth.ts + src/email.ts with esbuild and runs them on plain node with fakes (see test-helpers.mjs).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { env as helperEnv, fakeKv, load, root, signIn } from "./test-helpers.mjs";
const worker = (await load("src/index.ts", "index.mjs")).default;
const auth = await load("src/auth.ts", "auth.mjs");
const email = await load("src/email.ts", "email.mjs");
// Staff are identified by numeric GitHub id (4242 and 777 here) through the ROLE column in the database; logins are display-only.
const env = (o = {}) => {
  const e = helperEnv(o);
  e.DB.db.exec("INSERT OR IGNORE INTO developers (id, github_login, created_at, role) VALUES ('4242', 'staffer', 'x', 'staff'), ('777', 'staff777', 'x', 'staff')");
  return e;
};
const call = (e, path, init = {}) => worker.fetch(new Request("http://localhost:8787" + path, init), e);
const b64url = (buf) => buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const challengeOf = (verifier) => b64url(createHash("sha256").update(verifier).digest());
const VERIFIER = "v".repeat(43);
const CHALLENGE = challengeOf(VERIFIER);
/** Mocks GitHub's token + user endpoints for the callback. */
function mockGithub(login, id = 4242) {
  const real = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://github.com/login/oauth/access_token") return Response.json({ access_token: "gho_fake" });
    if (u === "https://api.github.com/user") return Response.json({ id, login });
    throw new Error("unexpected fetch " + u);
  };
  return () => { globalThis.fetch = real; };
}
const stateFrom = (res) => new URL(res.headers.get("location")).searchParams.get("state");
// ---- admin redirect + GitHub authorize redirect ------------------------------------------------------------
test("browser without a session on /admin/pending is redirected to /auth/github/login?mode=admin", async () => {
  const res = await call(env(), "/admin/pending", { headers: { accept: "text/html" } });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/auth/github/login?mode=admin");
  // non-browser clients still get a JSON 401
  assert.equal((await call(env(), "/admin/pending")).status, 401);
});
test("browser with a session is not redirected (adminRedirectToLogin returns null)", async () => {
  const token = "a".repeat(64);
  const e = env({ KV: fakeKv({ [`session:${token}`]: JSON.stringify({ githubId: "4242", login: "staffer", created: "x" }) }) });
  const req = new Request("http://x/admin/pending", { headers: { accept: "text/html", cookie: `memoria_session=${token}` } });
  assert.equal(await auth.adminRedirectToLogin(req, e), null);
});
test("/auth/github/login redirects to GitHub authorize with client_id, redirect_uri and state; no scope", async () => {
  const e = env();
  const res = await call(e, "/auth/github/login?mode=admin");
  assert.equal(res.status, 302);
  const u = new URL(res.headers.get("location"));
  assert.equal(u.origin + u.pathname, "https://github.com/login/oauth/authorize");
  assert.equal(u.searchParams.get("client_id"), "Iv1.testclientid");
  assert.equal(u.searchParams.get("redirect_uri"), "http://localhost:8787/auth/github/callback");
  assert.equal(u.searchParams.get("scope"), null);
  assert.match(u.searchParams.get("state"), /^[0-9a-f]{32}$/);
  assert.equal(JSON.parse(e.KV.m.get(`oauthstate:${u.searchParams.get("state")}`)).mode, "admin");
});
test("missing GitHub client id/secret shows a configuration error page, not a stub", async () => {
  for (const o of [{ GITHUB_CLIENT_ID: undefined }, { GITHUB_CLIENT_SECRET: "" }]) {
    const res = await call(env(o), "/auth/github/login?mode=admin");
    assert.equal(res.status, 503);
    assert.match(await res.text(), /GITHUB_CLIENT_ID/);
  }
});
// ---- callback: staff / non-staff / developer ----------------------------------------------------------------
async function callbackFor(e, login, mode = "admin", extra = "", id = 4242) {
  const start = await call(e, `/auth/github/login?mode=${mode}${extra}`);
  const restore = mockGithub(login, id);
  try { return await call(e, `/auth/github/callback?code=abc&state=${stateFrom(start)}`); } finally { restore(); }
}
test("staff login (by numeric id, whatever the login) gets a cookie and lands on /admin", async () => {
  const res = await callbackFor(env(), "other-STAFF", "admin", "", 777);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/admin");
  assert.match(res.headers.get("set-cookie"), /^memoria_session=[0-9a-f]{64}; Path=\/; HttpOnly; SameSite=Lax/);
});
test("non-staff GitHub user gets a 403 page naming the rejected login and numeric id, and no session", async () => {
  const e = env();
  const res = await callbackFor(e, "randomuser", "admin", "", 31337);
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("set-cookie"), null);
  const body = await res.text();
  assert.match(body, /<strong>randomuser<\/strong>/);
  assert.match(body, /31337/);
  assert.match(body, /Users page/);
  assert.doesNotMatch(body, /STAFF_GITHUB_IDS|wrangler\.jsonc/);
  assert.ok(![...e.KV.m.keys()].some((k) => k.startsWith("session:")));
});
test("a signed-in non-staff browser on /admin/pending sees the 403 page with sign-out", async () => {
  const e = env();
  const res = await call(e, "/admin/pending", { headers: await signIn(e, { id: 9, login: "nobody" }) });
  assert.equal(res.status, 403);
  const body = await res.text();
  assert.match(body, /<strong>nobody<\/strong>/);
  assert.match(body, /action="\/auth\/logout"/);
});
test("callback state is single use and unknown state is a clean error page", async () => {
  const e = env();
  const start = await call(e, "/auth/github/login?mode=admin");
  const s = stateFrom(start);
  const restore = mockGithub("staffer", 4242);
  try {
    assert.equal((await call(e, `/auth/github/callback?code=abc&state=${s}`)).status, 302);
    const again = await call(e, `/auth/github/callback?code=abc&state=${s}`);
    assert.equal(again.status, 400);
    assert.match(again.headers.get("content-type"), /text\/html/);
  } finally { restore(); }
});
test("developer web login (no cli_port) sets the session cookie and lands on /developer; the CLI token override page needs that session", async () => {
  const e = env();
  const res = await callbackFor(e, "somedev", "developer", "", 5001);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/developer");
  const cookie = res.headers.get("set-cookie");
  assert.match(cookie, /^memoria_session=[0-9a-f]{64}; Path=\/; HttpOnly; SameSite=Lax/);
  const page = await call(e, "/developer/session-token", { headers: { cookie: cookie.split(";")[0], accept: "text/html" } });
  assert.equal(page.status, 200);
  const body = await page.text();
  assert.match(body, /secret/);
  assert.match(body, /--session-token/);
  assert.equal((await call(e, "/developer/session-token", { headers: { accept: "text/html" } })).status, 302);
});
test("sign-out deletes the session and clears the cookie; /auth/signed-out offers sign-in", async () => {
  const token = "c".repeat(64);
  const e = env({ KV: fakeKv({ [`session:${token}`]: JSON.stringify({ githubId: "4242", login: "staffer", created: "x" }) }) });
  const res = await call(e, "/auth/logout", { method: "POST", headers: { cookie: `memoria_session=${token}`, "content-type": "application/x-www-form-urlencoded" }, body: "" });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), "/auth/signed-out");
  assert.match(res.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(e.KV.m.has(`session:${token}`), false);
  const page = await call(e, "/auth/signed-out");
  assert.match(await page.text(), /\/auth\/github\/login\?mode=admin/);
  // cross-origin cookie-authenticated logout is refused
  const evil = await call(e, "/auth/logout", { method: "POST", headers: { cookie: `memoria_session=${token}`, origin: "http://evil.example" } });
  assert.equal(evil.status, 403);
});
// ---- CLI login: cli_port validation, no open redirect, one-time code --------------------------------------
test("cli_port is accepted only as an integer 1024-65535 (and needs a valid challenge)", async () => {
  const ok = (p) => call(env(), `/auth/github/login?mode=developer&cli_port=${p}&cli_challenge=${CHALLENGE}`);
  for (const p of ["1024", "8080", "65535", "54321"]) assert.equal((await ok(p)).status, 302, p);
  for (const p of ["1023", "0", "65536", "99999", "-1", "80", "12.5", "1e4", "0x1F90", "abc", "", "8080/evil", "8080%2f@evil.com", "+8080", " 8080"])
    assert.equal((await ok(encodeURIComponent(p))).status, 400, `port ${JSON.stringify(p)}`);
  for (const c of ["", "short", CHALLENGE + "=", CHALLENGE.slice(1) + "!"])
    assert.equal((await call(env(), `/auth/github/login?mode=developer&cli_port=8080&cli_challenge=${encodeURIComponent(c)}`)).status, 400, c);
  assert.equal((await call(env(), `/auth/github/login?mode=admin&cli_port=8080&cli_challenge=${CHALLENGE}`)).status, 400); // CLI flow is developer-only
  assert.equal(auth.parseCliPort("8080"), 8080);
  assert.equal(auth.parseCliPort("8080.1"), null);
});
test("CLI callback redirects ONLY to http://127.0.0.1:<port>/callback?code=<hex> (no open redirect, no token in URL)", async () => {
  const e = env();
  // extra params that try to smuggle a different target must be ignored
  const res = await callbackFor(e, "somedev", "developer", `&cli_port=54321&cli_challenge=${CHALLENGE}&redirect=http://evil.example&next=//evil.example`);
  assert.equal(res.status, 302);
  const loc = new URL(res.headers.get("location"));
  assert.equal(loc.origin, "http://127.0.0.1:54321");
  assert.equal(loc.pathname, "/callback");
  assert.match(loc.searchParams.get("code"), /^[0-9a-f]{32}$/);
  assert.deepEqual([...loc.searchParams.keys()], ["code"]);
  assert.equal(res.headers.get("set-cookie"), null);
  assert.ok(![...e.KV.m.keys()].some((k) => k.startsWith("session:")), "no session exists before the code is redeemed");
  assert.ok(e.KV.ttl.get(`clicode:${loc.searchParams.get("code")}`) <= 300);
});
async function cliCode(e, login = "somedev", id = 5001) {
  const res = await callbackFor(e, login, "developer", `&cli_port=54321&cli_challenge=${CHALLENGE}`, id);
  return new URL(res.headers.get("location")).searchParams.get("code");
}
const redeem = (e, code, verifier) => call(e, "/auth/cli/token", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code, verifier }) });
test("/auth/cli/token: correct S256 verifier returns a working session token, and the code is single use", async () => {
  const e = env();
  const code = await cliCode(e);
  const res = await redeem(e, code, VERIFIER);
  assert.equal(res.status, 200);
  const j = await res.json();
  assert.match(j.token, /^[0-9a-f]{64}$/);
  assert.equal(j.login, "somedev");
  assert.equal(j.staff, false);
  assert.ok(e.KV.m.has(`session:${j.token}`));
  // staff flag follows the numeric id (4242 is staff, whatever the login)
  const staffCode = await cliCode(e, "renamed-staffer", 4242);
  assert.equal((await (await redeem(e, staffCode, VERIFIER)).json()).staff, true);
  assert.equal((await redeem(e, code, VERIFIER)).status, 400); // replay
});
test("/auth/cli/token: wrong verifier is refused and burns the code", async () => {
  const e = env();
  const code = await cliCode(e);
  assert.equal((await redeem(e, code, "w".repeat(43))).status, 400);
  assert.equal((await redeem(e, code, VERIFIER)).status, 400); // already consumed
  assert.ok(![...e.KV.m.keys()].some((k) => k.startsWith("session:")));
});
test("/auth/cli/token: expired (KV TTL elapsed), unknown and malformed codes are refused", async () => {
  const e = env();
  const code = await cliCode(e);
  e.KV.m.delete(`clicode:${code}`); // what KV does when the <=300s TTL elapses
  assert.equal((await redeem(e, code, VERIFIER)).status, 400);
  assert.equal((await redeem(e, "0".repeat(32), VERIFIER)).status, 400);
  assert.equal((await redeem(e, "nothex", VERIFIER)).status, 400);
  assert.equal((await redeem(e, code, "short")).status, 400);
});
// ---- email senders -----------------------------------------------------------------------------------------
test("CloudflareEmailSender calls env.EMAIL.send with to/from/subject/text containing the code", async () => {
  const sent = [];
  const sender = new email.CloudflareEmailSender({ send: async (m) => { sent.push(m); return { messageId: "<id@x>" }; } }, "Memoria Signing <noreply@example.com>");
  await sender.send({ to: "dev@example.com", subject: "Memoria signing: verify your email", text: "Your code is 123456." });
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].from, { email: "noreply@example.com", name: "Memoria Signing" });
  assert.equal(sent[0].to, "dev@example.com");
  assert.equal(sent[0].subject, "Memoria signing: verify your email");
  assert.match(sent[0].text, /123456/);
  assert.equal(email.parseFrom("noreply@example.com"), "noreply@example.com");
});
test("Cloudflare Email Service error codes map to clear errors", async () => {
  const fail = (code) => new email.CloudflareEmailSender({ send: async () => { throw Object.assign(new Error("boom"), { code }); } }, "a@b.c").send({ to: "x@y.z", subject: "s", text: "t" });
  await assert.rejects(fail("E_SENDER_DOMAIN_NOT_AVAILABLE"), (e) => e.status === 503 && /onboarded/.test(e.message));
  await assert.rejects(fail("E_RECIPIENT_PLAN_RESTRICTED"), (e) => e.status === 502 && /verified destination/.test(e.message));
  await assert.rejects(fail("E_RATE_LIMIT_EXCEEDED"), (e) => e.status === 429);
  await assert.rejects(fail("E_SOMETHING_ELSE"), (e) => e.status === 502 && /E_SOMETHING_ELSE/.test(e.message));
});
test("createEmailSender: Cloudflare sender by default; stub only with DEV_STUB=1 + E2E_STUB_EMAIL=1 + development", () => {
  const binding = { send: async () => ({ messageId: "x" }) };
  const kind = (o) => email.createEmailSender(env({ EMAIL: binding, ...o })).constructor.name;
  assert.equal(kind({}), "CloudflareEmailSender");
  assert.equal(kind({ DEV_STUB: "1" }), "CloudflareEmailSender"); // DEV_STUB alone must NOT select the stub
  assert.equal(kind({ E2E_STUB_EMAIL: "1" }), "CloudflareEmailSender");
  assert.equal(kind({ DEV_STUB: "1", E2E_STUB_EMAIL: "1" }), "StubEmailSender");
  assert.equal(kind({ DEV_STUB: "1", E2E_STUB_EMAIL: "1", ENVIRONMENT: "production" }), "CloudflareEmailSender");
  assert.throws(() => email.createEmailSender(env({ EMAIL: undefined })), (e) => e.status === 500);
});
test("E2E stubs (dev-login, /dev/last-email) are 404 unless DEV_STUB=1 + E2E_STUB_EMAIL=1; worker refuses stubs outside development", async () => {
  const post = (e) => call(e, "/auth/dev-login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ login: "x", id: "1" }) });
  for (const o of [{}, { DEV_STUB: "1" }, { E2E_STUB_EMAIL: "1" }]) {
    assert.equal((await post(env(o))).status, 404, JSON.stringify(o));
    assert.equal((await call(env(o), "/dev/last-email?to=a@b.c")).status, 404, JSON.stringify(o));
  }
  assert.equal((await post(env({ DEV_STUB: "1", E2E_STUB_EMAIL: "1" }))).status, 200);
  assert.equal((await call(env({ DEV_STUB: "1", E2E_STUB_EMAIL: "1" }), "/dev/last-email?to=a@b.c")).status, 200);
  assert.equal((await post(env({ DEV_STUB: "1", E2E_STUB_EMAIL: "1", ENVIRONMENT: "production" }))).status, 500);
  assert.equal((await call(env(), "/auth/dev-login")).status, 404); // the interactive stub login page is gone
});
// ---- routing sanity -------------------------------------------------------------------------------------------
test("every admin form action is routed in index.ts; no GET /auth/dev-login route; no Resend email vendor", () => {
  const index = readFileSync(join(root, "src/index.ts"), "utf8");
  for (const r of ['app.route("/admin", adminWeb)', 'app.post("/admin/blocklist"', 'app.post("/admin/blocklist/remove"', "/revoke\"", "/approve\"", "/deny\"",
    'app.post("/auth/logout"', 'app.post("/auth/cli/token"', 'app.post("/auth/dev-login"', 'app.route("/developer", developer)']) {
    assert.ok(index.includes(r), `missing route ${r}`);
  }
  assert.ok(!index.includes('app.get("/auth/dev-login"'));
  assert.ok(!/resend/i.test(readFileSync(join(root, "src/email.ts"), "utf8")));
});