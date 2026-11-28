// Tests for the Hono web app: host canonicalisation, HTML vs JSON errors, staff-by-id, audit log, the developer web flow
// (CSR form, Turnstile, source samples, email code, ownership), admin pages, CSP/headers and output escaping.
// Run: npm run test:web-ui. Bundles src/index.ts with esbuild and runs it on plain node against real SQLite (node:sqlite) + fakes.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { env as baseEnv, lastCode, load, makeCall, makeCsrPem, mockFetch, multipart, signIn, STAFF_ID } from "./test-helpers.mjs";

const worker = (await load("src/index.ts", "web-index.mjs")).default;
const staffMod = await load("src/staff.ts", "web-staff.mjs");
const csrMod = await load("src/csr.ts", "web-csr.mjs");
const call = makeCall(worker);
const ORIGIN = "http://localhost:8787";
const DEV = { id: 5001, login: "devperson" };
const OTHER = { id: 5002, login: "someoneelse" };
const STAFF = { id: STAFF_ID, login: "staffer" };
const MB = 1024 * 1024;

const html = { accept: "text/html" };
const text = (res) => res.text();
const post = (e, path, headers, body) => call(e, path, { method: "POST", headers: { origin: ORIGIN, ...headers }, body });
const form = (o) => new URLSearchParams(o).toString();
const urlenc = { "content-type": "application/x-www-form-urlencoded" };

/** Submits the developer request form. Returns { res, e } */
async function submit(e, who, o = {}) {
  const h = await signIn(e, who);
  const csr = o.csr ?? makeCsrPem(o.handle ?? o.fields?.handle ?? "Dev Handle");
  const fields = { handle: "Dev Handle", email: "dev@example.test", "cf-turnstile-response": "XXXX.DUMMY.TOKEN.XXXX", ...o.fields };
  if (o.csrAsText !== false && !o.csrFile) fields.csrPem = o.csrText ?? csr.pem;
  const files = {};
  if (o.csrFile) files.csrFile = { name: "memoria.csr.pem", bytes: o.csrFile, type: "application/x-pem-file" };
  if (o.sample !== null) files.sample = { name: o.sampleName ?? "mod-src.zip", bytes: o.sample ?? new Uint8Array([80, 75, 3, 4]) };
  const restore = o.keepFetch ? () => {} : mockFetch();
  try {
    const res = await post(e, "/developer/request", h, multipart(fields, files));
    return { res, h, csr };
  } finally { restore(); }
}
const idFromVerifyRedirect = (res) => /\/developer\/requests\/([0-9a-f-]{36})\/verify/.exec(res.headers.get("location"))[1];

/** Developer request through verification; returns the request id. */
async function verifiedRequest(e, who = DEV, o = {}) {
  const { res, h } = await submit(e, who, o);
  assert.equal(res.status, 303, await res.clone().text());
  const id = idFromVerifyRedirect(res);
  const code = lastCode(e, o.fields?.email ?? "dev@example.test");
  assert.match(code, /^\d{6}$/);
  const v = await post(e, `/developer/requests/${id}/verify`, { ...h, ...urlenc }, form({ code }));
  assert.equal(v.status, 303);
  return { id, h };
}

const staffPost = async (e, path, fields) => post(e, path, { ...(await signIn(e, STAFF)), ...urlenc }, form(fields));

// ---- host canonicalisation ----------------------------------------------------------------------------------------
test("127.0.0.1 browser requests are redirected to PUBLIC_BASE_URL with path and query preserved", async () => {
  const e = baseEnv();
  const res = await worker.fetch(new Request("http://127.0.0.1:8787/admin/requests?status=pending&q=a%20b", { headers: html }), e);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "http://localhost:8787/admin/requests?status=pending&q=a%20b");
  const plainGet = await worker.fetch(new Request("http://127.0.0.1:8787/crl/root.crl"), e);
  assert.equal(plainGet.status, 302);
  const formPost = await worker.fetch(new Request("http://127.0.0.1:8787/auth/logout", { method: "POST", headers: html }), e);
  assert.equal(formPost.status, 308);
  assert.equal(formPost.headers.get("location"), "http://localhost:8787/auth/logout");
});
test("requests with an Authorization header or non-HTML POSTs (CLI / ApiClient) are never redirected", async () => {
  const e = baseEnv();
  const bearer = await worker.fetch(new Request("http://127.0.0.1:8787/csr", { method: "POST", headers: { authorization: "Bearer " + "a".repeat(64), "content-type": "application/json" }, body: "{}" }), e);
  assert.equal(bearer.status, 401);
  const bearerGet = await worker.fetch(new Request("http://127.0.0.1:8787/admin/pending", { headers: { authorization: "Bearer " + "a".repeat(64) } }), e);
  assert.equal(bearerGet.status, 401);
  const jsonPost = await worker.fetch(new Request("http://127.0.0.1:8787/csr/" + "1".repeat(8) + "-1111-1111-1111-" + "1".repeat(12) + "/verify-email", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: "123456" }) }), e);
  assert.equal(jsonPost.status, 404); // served (unknown request), not redirected
  assert.equal((await call(e, "/crl/root.crl")).status, 200); // canonical host serves normally
});

// ---- HTML vs JSON errors --------------------------------------------------------------------------------------------
test("404 is an HTML page for browsers and JSON for API clients", async () => {
  const e = baseEnv();
  const b = await call(e, "/nope", { headers: html });
  assert.equal(b.status, 404);
  assert.match(b.headers.get("content-type"), /text\/html/);
  assert.match(await text(b), /Page not found/);
  const j = await call(e, "/nope");
  assert.equal(j.status, 404);
  assert.deepEqual(await j.json(), { error: "not found" });
});
test("403 (non-staff) is HTML for browsers and JSON for API clients", async () => {
  const e = baseEnv();
  const h = await signIn(e, DEV);
  const b = await call(e, "/admin/audit", { headers: h });
  assert.equal(b.status, 403);
  assert.match(b.headers.get("content-type"), /text\/html/);
  const j = await call(e, "/admin/audit", { headers: { cookie: h.cookie } });
  assert.equal(j.status, 403);
  assert.deepEqual(await j.json(), { error: "Staff role required." });
});
test("500 is an HTML page for browsers and JSON for API clients (unhandled error)", async () => {
  const e = baseEnv();
  const h = await signIn(e, STAFF);
  e.DB = { prepare: () => { throw new Error("db down"); }, batch: async () => { throw new Error("db down"); } };
  const b = await call(e, "/developer", { headers: h });
  assert.equal(b.status, 500);
  assert.match(b.headers.get("content-type"), /text\/html/);
  assert.doesNotMatch(await text(b), /db down/);
  const j = await call(e, "/developer", { headers: { cookie: h.cookie } });
  assert.equal(j.status, 500);
  assert.deepEqual(await j.json(), { error: "internal error" });
});
// ---- staff by numeric id ------------------------------------------------------------------------------------------------
test("BOOTSTRAP_ADMIN_GITHUB_IDS must be a JSON array of positive integers (clear 500 otherwise, nothing is served)", async () => {
  assert.deepEqual(staffMod.parseBootstrapAdminIds(baseEnv({ BOOTSTRAP_ADMIN_GITHUB_IDS: [] })), []); // an empty list is valid: nobody is seeded
  for (const bad of ["a,b", "37368,900000001", "[37368]", ["a", "b"], [0], [-1], [1.5], undefined, null, 37368, [37368, "x"], [[1]], { 0: 1 }]) {
    const e = baseEnv({ BOOTSTRAP_ADMIN_GITHUB_IDS: bad });
    const res = await call(e, "/crl/root.crl");
    assert.equal(res.status, 500, JSON.stringify(bad));
    assert.match((await res.json()).error, /BOOTSTRAP_ADMIN_GITHUB_IDS must be a JSON array of positive integers/);
    const b = await call(e, "/", { headers: html });
    assert.equal(b.status, 500);
    assert.match(await text(b), /BOOTSTRAP_ADMIN_GITHUB_IDS must be a JSON array/);
  }
  assert.deepEqual(staffMod.parseBootstrapAdminIds(baseEnv()), [37368]);
});
test("renaming a GitHub login neither grants nor removes staff access (identity is the numeric id in the database)", async () => {
  const e = baseEnv();
  // staff id with a completely different login still gets in
  assert.equal((await call(e, "/admin", { headers: await signIn(e, { id: STAFF_ID, login: "totally-renamed" }) })).status, 200);
  // a non-staff id that has taken over a staff-looking login does not
  const e2 = baseEnv();
  const res = await call(e2, "/admin", { headers: await signIn(e2, { id: 777, login: "staffer" }) });
  assert.equal(res.status, 403);
  const dev = await call(e2, "/admin/pending", { headers: { cookie: (await signIn(e2, { id: 778, login: "memoria-staff-dev" })).cookie } });
  assert.equal(dev.status, 403);
  assert.equal(await staffMod.getRole(e2, "777"), "user");
  assert.equal(await staffMod.getRole(e, String(STAFF_ID)), "staff");
  assert.equal(await staffMod.getRole(e, "staffer"), null);
});
test("the 403 not-staff page shows the rejected login AND numeric id and tells them an admin grants the role", async () => {
  const e = baseEnv();
  const res = await call(e, "/admin", { headers: await signIn(e, { id: 31337, login: "randomuser" }) });
  assert.equal(res.status, 403);
  const body = await text(res);
  assert.match(body, /<strong>randomuser<\/strong>/);
  assert.match(body, /31337/);
  assert.match(body, /Users page/);
  assert.doesNotMatch(body, /STAFF_GITHUB_IDS|wrangler\.jsonc/);
});
// ---- security headers ---------------------------------------------------------------------------------------------------------
test("CSP, nosniff, referrer-policy and frame-ancestors are on HTML, JSON, CSS and redirects", async () => {
  const e = baseEnv();
  const check = (res, html) => {
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("referrer-policy"), "same-origin");
    const csp = res.headers.get("content-security-policy");
    assert.match(csp, /frame-ancestors 'none'/);
    if (html) {
      assert.match(csp, /script-src 'self' https:\/\/challenges\.cloudflare\.com/);
      assert.match(csp, /frame-src https:\/\/challenges\.cloudflare\.com/);
      assert.match(csp, /style-src 'self'(;|$)/);
      assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    }
  };
  check(await call(e, "/", { headers: html }), true);
  check(await call(e, "/nope", { headers: html }), true);
  check(await call(e, "/nope"), false);
  check(await call(e, "/assets/app.css"), false);
  check(await call(e, "/crl/root.crl"), false);
  check(await call(e, "/admin", { headers: html }), false); // 302 to sign-in
  check(await call(e, "/auth/github/login?mode=developer"), false); // Response with a Location header
});
test("pages never use inline <style>, style=\"\", inline <script> or on* handlers", async () => {
  const e = baseEnv();
  const { id, h } = await verifiedRequest(e);
  const sh = await signIn(e, STAFF);
  const pages = [
    ["/", {}], ["/nope", html], ["/developer", h], ["/developer/request", h], [`/developer/requests/${id}`, h], [`/developer/requests/${id}/verify`, h],
    ["/admin", sh], ["/admin/pending", sh], ["/admin/requests", sh], [`/admin/requests/${id}`, sh], ["/admin/certificates", sh], ["/admin/blocklist", sh], ["/admin/audit", sh],
  ];
  for (const [path, headers] of pages) {
    const res = await call(e, path, { headers: { accept: "text/html", ...headers } });
    assert.ok([200, 404].includes(res.status), `${path} -> ${res.status}`);
    const body = await text(res);
    assert.doesNotMatch(body, /<style[\s>]/i, path);
    assert.doesNotMatch(body, /\sstyle=/i, path);
    assert.doesNotMatch(body, /<script(?![^>]*\ssrc=)/i, path);
    assert.doesNotMatch(body, /\son[a-z]+=/i, path);
    assert.match(body, /<link rel="stylesheet" href="\/assets\/app\.css"/, path);
  }
});

// ---- public pages -----------------------------------------------------------------------------------------------------------------
test("home page is HTML with sign-in, developer/staff links and the public revocation data", async () => {
  const res = await call(baseEnv(), "/", { headers: html });
  assert.equal(res.status, 200);
  const body = await text(res);
  for (const href of ["/auth/github/login?mode=developer", 'href="/developer"', 'href="/admin"', "/crl/root.crl", "/crl/issuing.crl", "/crl/dll-blocklist.json"]) assert.ok(body.includes(href), href);
  const css = await call(baseEnv(), "/assets/app.css");
  assert.equal(css.status, 200);
  assert.match(css.headers.get("content-type"), /text\/css/);
  assert.match(await text(css), /prefers-color-scheme: light/);
});
test("signed-in header shows the GitHub login, an avatar built from the numeric id, and Sign out", async () => {
  const e = baseEnv();
  const body = await text(await call(e, "/", { headers: await signIn(e, DEV) }));
  assert.match(body, /devperson/);
  assert.match(body, /https:\/\/avatars\.githubusercontent\.com\/u\/5001\?s=64/);
  assert.match(body, /action="\/auth\/logout"/);
});
test("browsers without a session are sent to GitHub sign-in from /developer and /admin; API clients get JSON 401", async () => {
  const e = baseEnv();
  const a = await call(e, "/developer", { headers: html });
  assert.equal(a.status, 302);
  assert.equal(a.headers.get("location"), "/auth/github/login?mode=developer");
  const b = await call(e, "/admin/audit", { headers: html });
  assert.equal(b.headers.get("location"), "/auth/github/login?mode=admin");
  assert.equal((await call(e, "/developer")).status, 401);
  assert.equal((await call(e, "/admin/requests")).status, 401);
});
test("session cookie is Secure only when PUBLIC_BASE_URL is https; always HttpOnly + SameSite=Lax", async () => {
  for (const [base, secure] of [["http://localhost:8787", false], ["https://signing.example.test", true]]) {
    const e = baseEnv({ PUBLIC_BASE_URL: base });
    const start = await worker.fetch(new Request(base + "/auth/github/login?mode=developer"), e);
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    const restore = mockFetch({ github: { id: 5001, login: "devperson" } });
    try {
      const res = await worker.fetch(new Request(`${base}/auth/github/callback?code=abc&state=${state}`), e);
      assert.equal(res.status, 302);
      assert.equal(res.headers.get("location"), "/developer");
      const cookie = res.headers.get("set-cookie");
      assert.match(cookie, /HttpOnly; SameSite=Lax/);
      assert.equal(/; Secure/.test(cookie), secure, base);
    } finally { restore(); }
  }
});

// ---- developer web flow ----------------------------------------------------------------------------------------------------------
test("developer flow: CSR upload + Turnstile + sample, email code, request page with fingerprint, then approval and download", async () => {
  const e = baseEnv();
  const csr = makeCsrPem("Dev Handle");
  const { res, h } = await submit(e, DEV, { csr, csrAsText: false, csrFile: Buffer.from(csr.pem) });
  assert.equal(res.status, 303);
  const id = idFromVerifyRedirect(res);
  const rows = e.DB.rows("SELECT * FROM cert_requests");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].developer_id, "5001");
  assert.equal(rows[0].source_sample_ref, `r2:samples/${id}/mod-src.zip`);
  assert.ok(e.SAMPLES.objects.has(`samples/${id}/mod-src.zip`));
  assert.equal(rows[0].email_verified, 0);

  const verifyPage = await text(await call(e, `/developer/requests/${id}/verify`, { headers: h }));
  assert.match(verifyPage, /dev@example\.test/);
  // wrong code -> inline error, then right code
  const bad = await post(e, `/developer/requests/${id}/verify`, { ...h, ...urlenc }, form({ code: "000000" }));
  assert.equal(bad.status, 400);
  assert.match(await text(bad), /Incorrect code/);
  const ok = await post(e, `/developer/requests/${id}/verify`, { ...h, ...urlenc }, form({ code: lastCode(e, "dev@example.test") }));
  assert.equal(ok.status, 303);
  assert.equal(e.DB.rows("SELECT email_verified FROM cert_requests")[0].email_verified, 1);

  const detail = await text(await call(e, `/developer/requests/${id}`, { headers: { cookie: h.cookie, accept: "text/html" } }));
  const fp = "SHA256:" + createHash("sha256").update(csr.spki).digest("hex");
  assert.ok(detail.includes(fp), "fingerprint of the CSR public key");
  assert.match(detail, /pending/i);

  // staff approve through the admin form endpoint
  const ap = await staffPost(e, `/admin/${id}/approve`, { reason: "looks fine", next: `/admin/requests/${id}` });
  assert.equal(ap.status, 303);
  assert.equal(ap.headers.get("location"), `/admin/requests/${id}`);
  const serial = e.DB.rows("SELECT serial FROM certificates")[0].serial;
  const done = await text(await call(e, `/developer/requests/${id}`, { headers: h }));
  assert.match(done, new RegExp(`memoria-${serial}\\.crt`));
  assert.match(done, /accept --file/);
  const dl = await call(e, `/developer/certificates/${serial}/download`, { headers: h });
  assert.equal(dl.status, 200);
  assert.equal(dl.headers.get("content-disposition"), `attachment; filename="memoria-${serial}.crt"`);
  const bundle = await text(dl);
  assert.equal((bundle.match(/BEGIN CERTIFICATE/g) ?? []).length, 3, "author cert + staff CA + issuing CA");
  const dl2 = await call(e, `/developer/requests/${id}/certificate`, { headers: h });
  assert.equal(await text(dl2), bundle);
  const dash = await text(await call(e, "/developer", { headers: h }));
  assert.match(dash, new RegExp(serial));
  assert.match(dash, /Dev Handle/);
});
test("CSR form rejects a private key (uploaded or pasted), stores nothing and does not echo it back", async () => {
  const secret = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRETSECRETSECRET";
  const key = `-----BEGIN PRIVATE KEY-----\n${secret}\n-----END PRIVATE KEY-----\n`;
  for (const mode of ["paste", "file", "ec", "mixed"]) {
    const e = baseEnv();
    const o = mode === "file" ? { csrAsText: false, csrFile: Buffer.from(key) }
      : mode === "ec" ? { csrText: key.replace(/PRIVATE KEY/g, "EC PRIVATE KEY") }
      : mode === "mixed" ? { csrText: makeCsrPem().pem + key } : { csrText: key };
    const { res } = await submit(e, DEV, o);
    assert.equal(res.status, 400, mode);
    const body = await text(res);
    assert.match(body, /PRIVATE KEY/);
    assert.match(body, /Never upload or paste a private key/);
    assert.ok(!body.includes(secret), "private key text must not be echoed");
    assert.equal(e.DB.rows("SELECT * FROM cert_requests").length, 0);
    assert.equal(e.SAMPLES.objects.size, 0);
    assert.equal(e.SIGNER.calls.length, 0, "never even sent to the container");
    assert.equal(e.EMAIL.sent.length, 0);
  }
});
test("CSR form field validation: inline errors, nothing stored, entered values kept", async () => {
  const e = baseEnv();
  const { res } = await submit(e, DEV, { fields: { handle: "<b>bad</b>", email: "not-an-email" }, sample: null });
  assert.equal(res.status, 400);
  const body = await text(res);
  assert.match(body, /handle contains unsupported characters/);
  assert.match(body, /A valid email is required/);
  assert.match(body, /source sample is required/);
  assert.match(body, /aria-invalid="true"/);
  assert.ok(!body.includes("<b>bad</b>"), "escaped");
  assert.equal(e.DB.rows("SELECT * FROM cert_requests").length, 0);
  const notCsr = await submit(baseEnv(), DEV, { csrText: "hello" });
  assert.equal(notCsr.res.status, 400);
  assert.match(await text(notCsr.res), /not a PEM certificate request/);
  const rejected = baseEnv();
  const bad = await submit(rejected, DEV, { csrText: "-----BEGIN CERTIFICATE REQUEST-----\nBADCSR\n-----END CERTIFICATE REQUEST-----\n" });
  assert.equal(bad.res.status, 400);
  assert.match(await text(bad.res), /The CSR was rejected/);
  assert.equal(rejected.DB.rows("SELECT * FROM cert_requests").length, 0);
});
test("Turnstile is verified server-side: the always-fail test secret rejects, the always-pass secret accepts", async () => {
  const fail = baseEnv({ TURNSTILE_SECRET: "2x0000000000000000000000000000000AA" });
  const r1 = await submit(fail, DEV);
  assert.equal(r1.res.status, 403);
  assert.match(await text(r1.res), /Turnstile verification failed/);
  assert.equal(fail.DB.rows("SELECT * FROM cert_requests").length, 0);
  assert.equal(fail.SAMPLES.objects.size, 0);
  assert.equal(fail.EMAIL.sent.length, 0);
  const missing = baseEnv();
  const r2 = await submit(missing, DEV, { fields: { "cf-turnstile-response": undefined } });
  assert.equal(r2.res.status, 400);
  assert.match(await text(r2.res), /complete the verification challenge/);
  const pass = baseEnv();
  assert.equal((await submit(pass, DEV)).res.status, 303);
  // the JSON API keeps the same Turnstile behaviour
  const restore = mockFetch();
  try {
    const j = await post(fail, "/csr", { cookie: (await signIn(fail, DEV)).cookie, "content-type": "application/json" },
      JSON.stringify({ csrPem: makeCsrPem().pem, handle: "x", email: "a@b.test", turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }));
    assert.equal(j.status, 403);
  } finally { restore(); }
});test("source sample: exactly 5 MB is accepted, 5 MB + 1 byte and empty files are rejected", async () => {
  const ok = baseEnv();
  const a = await submit(ok, DEV, { sample: new Uint8Array(5 * MB) });
  assert.equal(a.res.status, 303);
  assert.equal([...ok.SAMPLES.objects.values()][0].bytes.length, 5 * MB);
  const big = baseEnv();
  const b = await submit(big, DEV, { sample: new Uint8Array(5 * MB + 1) });
  assert.ok([400, 413].includes(b.res.status), String(b.res.status));
  assert.match(await text(b.res), /too large/);
  assert.equal(big.DB.rows("SELECT * FROM cert_requests").length, 0);
  assert.equal(big.SAMPLES.objects.size, 0);
  const empty = baseEnv();
  const c = await submit(empty, DEV, { sample: new Uint8Array(0) });
  assert.equal(c.res.status, 400);
  assert.match(await text(c.res), /empty/);
});
test("source sample download is staff-only: anonymous redirected/401, developer 403, staff gets an attachment", async () => {
  const e = baseEnv();
  const payload = new Uint8Array([1, 2, 3, 4, 5, 250]);
  const { id, h } = await verifiedRequest(e, DEV, { sample: payload, sampleName: "../weird name.zip" });
  const url = `/admin/requests/${id}/source-sample`;
  const anon = await call(e, url, { headers: html });
  assert.equal(anon.status, 302);
  assert.equal((await call(e, url)).status, 401);
  assert.equal((await call(e, url, { headers: h })).status, 403); // the uploading developer is not staff
  const other = await call(e, url, { headers: await signIn(e, OTHER) });
  assert.equal(other.status, 403);
  const res = await call(e, url, { headers: await signIn(e, STAFF) });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "application/octet-stream");
  assert.match(res.headers.get("content-disposition"), /^attachment; filename="[A-Za-z0-9._-]+"$/);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.deepEqual(new Uint8Array(await res.arrayBuffer()), payload);
  // the stored key never leaks a path component from the client file name
  assert.ok([...e.SAMPLES.objects.keys()].every((k) => new RegExp(`^samples/${id}/[A-Za-z0-9._-]+$`).test(k)));
  // no public route serves samples
  assert.equal((await call(e, `/samples/${id}`)).status, 404);
});
test("developers only see their own requests and certificates (others get 404)", async () => {
  const e = baseEnv();
  const { id } = await verifiedRequest(e, DEV);
  await staffPost(e, `/admin/${id}/approve`, { reason: "" });
  const serial = e.DB.rows("SELECT serial FROM certificates")[0].serial;
  const o = await signIn(e, OTHER);
  for (const [method, path] of [["GET", `/developer/requests/${id}`], ["GET", `/developer/requests/${id}/verify`], ["GET", `/developer/requests/${id}/certificate`], ["GET", `/developer/certificates/${serial}/download`]]) {
    const res = await call(e, path, { method, headers: o });
    assert.equal(res.status, 404, path);
  }
  assert.equal((await post(e, `/developer/requests/${id}/resend`, o, "")).status, 404);
  const dash = await text(await call(e, "/developer", { headers: o }));
  assert.doesNotMatch(dash, /Dev Handle/);
  assert.equal((await call(e, `/developer/requests/${id}/certificate`, { headers: { ...o, accept: "*/*" } })).status, 404);
});
test("resend: 60 s cooldown, then at most 5 codes per hour", async () => {
  const e = baseEnv();
  const { res, h } = await submit(e, DEV);
  const id = idFromVerifyRedirect(res);
  const sentBefore = e.EMAIL.sent.length;
  const r1 = await post(e, `/developer/requests/${id}/resend`, h, "");
  assert.equal(r1.status, 303);
  assert.equal(e.EMAIL.sent.length, sentBefore + 1);
  assert.equal(e.KV.ttl.get(`resend:${id}`), 60);
  const r2 = await post(e, `/developer/requests/${id}/resend`, h, "");
  assert.equal(r2.status, 429);
  assert.match(await text(r2), /wait a minute/);
  assert.equal(e.EMAIL.sent.length, sentBefore + 1);
  for (let i = 0; i < 4; i++) { // 1 + 4 = 5 codes in the hour
    e.KV.m.delete(`resend:${id}`); // pretend the 60 s cooldown elapsed
    assert.equal((await post(e, `/developer/requests/${id}/resend`, h, "")).status, 303, `resend ${i + 2}`);
  }
  e.KV.m.delete(`resend:${id}`);
  const last = await post(e, `/developer/requests/${id}/resend`, h, "");
  assert.equal(last.status, 429);
  assert.match(await text(last), /Too many codes/);
});
test("state-changing form posts need a same-origin Origin header", async () => {
  const e = baseEnv();
  const h = await signIn(e, DEV);
  const res = await call(e, "/developer/request", { method: "POST", headers: { ...h, origin: "http://evil.example" }, body: multipart({ handle: "x" }) });
  assert.equal(res.status, 403);
  const s = await signIn(e, STAFF);
  const evil = await call(e, "/admin/blocklist", { method: "POST", headers: { ...s, ...urlenc, origin: "http://evil.example" }, body: form({ sha256: "a".repeat(64), reason: "x" }) });
  assert.equal(evil.status, 403);
});

// ---- JSON API contract (CLI / ApiClient) ------------------------------------------------------------------------------------------------
test("JSON API keeps its contract: POST /csr, verify-email, status, certificate, admin approve", async () => {
  const e = baseEnv();
  const restore = mockFetch();
  try {
    const dev = { cookie: (await signIn(e, DEV)).cookie, "content-type": "application/json" };
    const created = await post(e, "/csr", dev, JSON.stringify({ csrPem: makeCsrPem().pem, handle: "Json Dev", email: "json@example.test", sourceSampleRef: "sample-1", turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }));
    assert.equal(created.status, 201);
    const { id, status, emailVerified } = await created.json();
    assert.deepEqual([status, emailVerified], ["pending", false]);
    assert.equal(e.DB.rows("SELECT source_sample_ref FROM cert_requests")[0].source_sample_ref, "sample-1");
    // field errors keep their messages and order
    const bad = await post(e, "/csr", dev, JSON.stringify({ csrPem: makeCsrPem().pem, handle: "", email: "x", turnstileToken: "t" }));
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, "handle is required.");
    const bad2 = await post(e, "/csr", dev, JSON.stringify({ csrPem: makeCsrPem().pem, handle: "ok", email: "x", turnstileToken: "t" }));
    assert.equal((await bad2.json()).error, "A valid email is required.");
    assert.equal((await post(e, `/csr/${id}/verify-email`, { "content-type": "application/json" }, JSON.stringify({ code: "000000" }))).status, 400);
    const v = await post(e, `/csr/${id}/verify-email`, { "content-type": "application/json" }, JSON.stringify({ code: lastCode(e, "json@example.test") }));
    assert.deepEqual(await v.json(), { emailVerified: true });
    assert.deepEqual(await (await call(e, `/csr/${id}/status`)).json(), { id, status: "pending", emailVerified: true, reviewReason: null });
    assert.equal((await call(e, `/csr/${id}/certificate`)).status, 404);
    const bearer = { authorization: "Bearer " + (await signIn(e, STAFF)).cookie.split("=")[1], "content-type": "application/json" };
    const ap = await post(e, `/admin/${id}/approve`, bearer, JSON.stringify({ reason: "ok" }));
    assert.equal(ap.status, 200);
    const j = await ap.json();
    assert.deepEqual([j.id, j.status], [id, "approved"]);
    const cert = await call(e, `/csr/${id}/certificate`);
    assert.equal(cert.headers.get("content-type"), "application/x-pem-file");
    const pend = await call(e, "/admin/pending", { headers: bearer });
    assert.deepEqual(await pend.json(), { pending: [] });
  } finally { restore(); }
});

// ---- audit log + admin pages ---------------------------------------------------------------------------------------------------------------
test("every approve / deny / revoke / blocklist add / remove writes an audit row with the GitHub id and a login snapshot", async () => {
  const e = baseEnv();
  const a = await verifiedRequest(e, DEV, { fields: { email: "a@example.test" } });
  const b = await verifiedRequest(e, DEV, { fields: { email: "b@example.test", handle: "Second" } });
  const staffLogin = { id: STAFF_ID, login: "first-login" };
  const post1 = async (path, fields) => post(e, path, { ...(await signIn(e, staffLogin)), ...urlenc }, form(fields));
  assert.equal((await post1(`/admin/${a.id}/approve`, { reason: "good" })).status, 303);
  assert.equal((await post1(`/admin/${b.id}/deny`, { reason: "no thanks" })).status, 303);
  const serial = e.DB.rows("SELECT serial FROM certificates")[0].serial;
  staffLogin.login = "renamed-login"; // same numeric id, new login
  assert.equal((await post1(`/admin/certificates/${serial}/revoke`, { reason: "keyCompromise: leaked" })).status, 303);
  const hash = "ab".repeat(32);
  assert.equal((await post1("/admin/blocklist", { sha256: hash, reason: "bad build" })).status, 303);
  assert.equal((await post1("/admin/blocklist/remove", { sha256: hash })).status, 303);

  const rows = e.DB.rows("SELECT * FROM audit_log ORDER BY id");
  assert.deepEqual(rows.map((r) => r.action), ["staff_ca.issue", "request.approve", "request.deny", "certificate.revoke", "blocklist.add", "blocklist.remove"]);
  assert.ok(rows.every((r) => r.actor_id === String(STAFF_ID)), "actor is the numeric id");
  assert.deepEqual(rows.map((r) => r.actor_login), ["first-login", "first-login", "first-login", "renamed-login", "renamed-login", "renamed-login"]);
  const staffCa = e.DB.rows("SELECT serial FROM staff_cas")[0].serial;
  assert.deepEqual(rows.map((r) => [r.target_type, r.target_id]), [["staff_ca", staffCa], ["request", a.id], ["request", b.id], ["certificate", serial], ["blocklist", hash], ["blocklist", hash]]);
  assert.match(rows[1].note, /good/);
  assert.equal(rows[2].note, "no thanks");
  assert.equal(rows[3].note, "keyCompromise: leaked");
  assert.ok(rows.every((r) => /^\d{4}-\d\d-\d\dT/.test(r.at)));
  // reviewed_by / revoked_by hold the id, the login is only a snapshot
  const rq = e.DB.rows("SELECT id, reviewed_by, reviewed_by_login FROM cert_requests ORDER BY created_at");
  assert.ok(rq.every((r) => r.reviewed_by === String(STAFF_ID) && r.reviewed_by_login === "first-login"));
  const rv = e.DB.rows("SELECT * FROM revocations")[0];
  assert.equal(rv.revoked_by, String(STAFF_ID));
  assert.equal(rv.revoked_by_login, "renamed-login");

  const page = await text(await call(e, "/admin/audit", { headers: await signIn(e, STAFF) }));
  for (const s of ["request.approve", "request.deny", "certificate.revoke", "blocklist.add", "blocklist.remove", "renamed-login", `#${STAFF_ID}`]) assert.ok(page.includes(s), s);
});
test("a failed action (e.g. approving an unverified request) writes no audit row", async () => {
  const e = baseEnv();
  const { res } = await submit(e, DEV);
  const id = idFromVerifyRedirect(res);
  const r = await staffPost(e, `/admin/${id}/approve`, { reason: "" });
  assert.equal(r.status, 409);
  assert.equal(e.DB.rows("SELECT * FROM audit_log").length, 0);
});
test("admin pages render: dashboard counts, pending, filtered requests, request detail, certificates, blocklist", async () => {
  const e = baseEnv();
  const a = await verifiedRequest(e, DEV, { fields: { email: "a@example.test", handle: "Alpha" } });
  await verifiedRequest(e, DEV, { fields: { email: "b@example.test", handle: "Bravo" } });
  const sh = await signIn(e, STAFF);
  await staffPost(e, `/admin/${a.id}/approve`, { reason: "" });
  const get = async (p) => text(await call(e, p, { headers: sh }));
  const dash = await get("/admin");
  assert.match(dash, /Staff dashboard/);
  assert.match(dash, /class="num">1<\/div><div class="label">Pending requests/);
  assert.match(dash, /request\.approve/);
  const pending = await get("/admin/pending");
  assert.match(pending, /Bravo/);
  assert.doesNotMatch(pending, /Alpha/);
  const all = await get("/admin/requests");
  assert.ok(all.includes("Alpha") && all.includes("Bravo"));
  const filtered = await get("/admin/requests?status=approved");
  assert.ok(filtered.includes("Alpha") && !filtered.includes("Bravo"));
  const search = await get("/admin/requests?q=brav");
  assert.ok(search.includes("Bravo") && !search.includes("Alpha"));
  assert.ok((await get("/admin/requests?q=devpers")).includes("Alpha"), "search by GitHub login");
  assert.ok(!(await get("/admin/requests?q=%25")).includes("Alpha"), "LIKE wildcards are escaped");
  const detail = await get(`/admin/requests/${a.id}`);
  for (const s of ["CSR subject", "CN=Alpha", "SHA256:", "a@example.test", "email verified", "Download source sample", "request.approve", "devperson"]) assert.ok(detail.includes(s), s);
  const certs = await get("/admin/certificates");
  assert.match(certs, /Revoke/);
  assert.match(certs, /keyCompromise/);
  assert.doesNotMatch(await get("/admin/certificates?status=revoked"), /name="reason"/);
  assert.match(await get("/admin/blocklist"), /Block a hash/);
  assert.equal((await call(e, "/admin/requests/not-a-uuid", { headers: sh })).status, 404);
  assert.equal((await call(e, "/admin/requests/11111111-2222-3333-4444-555555555555", { headers: sh })).status, 404);
});
test("form posts go back to the page via a whitelisted `next`, with a one-shot flash message", async () => {
  const e = baseEnv();
  const { id } = await verifiedRequest(e);
  const sh = await signIn(e, STAFF);
  const evil = await post(e, `/admin/${id}/deny`, { ...sh, ...urlenc }, form({ reason: "r", next: "//evil.example/x" }));
  assert.equal(evil.headers.get("location"), "/admin/pending");
  const e2 = baseEnv();
  const r2 = await verifiedRequest(e2);
  const ok = await post(e2, `/admin/${r2.id}/deny`, { ...(await signIn(e2, STAFF)), ...urlenc }, form({ reason: "nope", next: `/admin/requests/${r2.id}` }));
  assert.equal(ok.headers.get("location"), `/admin/requests/${r2.id}`);
  const flashCookie = ok.headers.get("set-cookie");
  assert.match(flashCookie, /^memoria_flash=success\./);
  assert.match(flashCookie, /HttpOnly; SameSite=Lax; Max-Age=60/);
  const sh2 = await signIn(e2, STAFF);
  const page = await call(e2, `/admin/requests/${r2.id}`, { headers: { ...sh2, cookie: sh2.cookie + "; " + flashCookie.split(";")[0] } });
  assert.match(await text(page), /Request denied/);
  assert.match(page.headers.get("set-cookie"), /memoria_flash=; .*Max-Age=0/);
});
test("untrusted text is HTML-escaped on every page", async () => {
  const evil = `<img src=x onerror=alert(1)>`;
  const e = baseEnv();
  const restore = mockFetch();
  try {
    // free-text values that reach pages: JSON-API source sample ref, deny reason, blocklist reason, review note
    const dev = { cookie: (await signIn(e, DEV)).cookie, "content-type": "application/json" };
    const c = await post(e, "/csr", dev, JSON.stringify({ csrPem: makeCsrPem().pem, handle: "Esc", email: "esc@example.test", sourceSampleRef: evil, turnstileToken: "t" }));
    const { id } = await c.json();
    const sh = await signIn(e, STAFF);
    await post(e, "/admin/blocklist", { ...sh, ...urlenc }, form({ sha256: "cd".repeat(32), reason: evil }));
    await post(e, `/csr/${id}/verify-email`, { "content-type": "application/json" }, JSON.stringify({ code: lastCode(e, "esc@example.test") }));
    await post(e, `/admin/${id}/deny`, { ...sh, ...urlenc }, form({ reason: evil }));
    for (const [p, headers] of [[`/admin/requests/${id}`, sh], ["/admin/blocklist", sh], ["/admin/audit", sh], ["/admin", sh], [`/developer/requests/${id}`, dev]]) {
      const body = await text(await call(e, p, { headers: { accept: "text/html", ...headers } }));
      assert.ok(!body.includes(evil), `${p} leaked raw markup`);
    }
    assert.ok((await text(await call(e, "/admin/audit", { headers: sh }))).includes("&lt;img src=x onerror=alert(1)&gt;"));
  } finally { restore(); }
});

// ---- CSR display parser -------------------------------------------------------------------------------------------------------------------
test("csr parser returns the subject and the SPKI fingerprint; garbage returns null", async () => {
  const { pem, spki } = makeCsrPem("Parsed Name");
  const d = await csrMod.csrDisplay(pem);
  assert.equal(d.subject, "CN=Parsed Name");
  assert.equal(d.fingerprint, "SHA256:" + createHash("sha256").update(spki).digest("hex"));
  assert.equal(await csrMod.csrDisplay("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----"), null);
});
