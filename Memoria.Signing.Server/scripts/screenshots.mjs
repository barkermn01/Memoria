// Drives the whole web flow in a headless browser against a RUNNING server started with start-server.ps1 -E2EStubs, and saves
// screenshots of every page. NOT part of `npm test` (it needs the real server, Docker, Edge/Chromium and the Windows signing tools).
//
// GitHub sign-in cannot be automated, so the E2E stub login (POST /auth/dev-login, only present in -E2EStubs mode) stands in for it.
// The real GitHub sign-in is done live by a human; everything after the session cookie is the same code path.
//
//   node scripts/screenshots.mjs --cli <Memoria.Signing.Cli.exe> --dll <signed-test-dll-copy> --out <screenshots dir> [--base http://localhost:8787]
//
// Steps: developer (stub login) -> CLI `csr` -> upload CSR + source sample + Turnstile TEST widget -> email code -> staff approve
// -> download the certificate -> CLI `accept --file` -> `sign` -> `verify` -> blocklist -> verify -> revoke -> verify.
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";

const arg = (name, def) => {
  const i = process.argv.indexOf("--" + name);
  return i > 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "http://localhost:8787");
const CLI = arg("cli");
const DLL_SRC = arg("dll");
const OUT = arg("out");
if (!CLI || !DLL_SRC || !OUT) {
  console.error("usage: node scripts/screenshots.mjs --cli <exe> --dll <dll> --out <dir> [--base <url>]");
  process.exit(2);
}
mkdirSync(OUT, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "memoria-web-flow-"));
const certDir = join(tmp, "cert");
const dll = join(tmp, "Memoria.Scripts.WebFlowTest.dll");
copyFileSync(DLL_SRC, dll);
const results = [];
const note = (step, detail) => { results.push({ step, detail }); console.log(`[${results.length}] ${step}: ${detail}`); };

const cli = (...a) => {
  const r = spawnSync(CLI, [...a, "--server", BASE, "--cert-dir", certDir], { encoding: "utf8" });
  return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
};

async function launch() {
  try {
    return await chromium.launch();
  } catch {
    return await chromium.launch({ channel: "msedge" }); // no downloaded Chromium: use the Edge that ships with Windows
  }
}

const browser = await launch();
// Every page of every context is watched: a CSP violation (blocked inline style/script) or an uncaught page error fails the run.
const problems = [];
const watch = (page) => {
  page.on("pageerror", (e) => problems.push("pageerror " + page.url() + ": " + e.message));
  page.on("console", (m) => { if (/content security policy|refused to (apply|execute|load)/i.test(m.text())) problems.push("csp " + page.url() + ": " + m.text().slice(0, 200)); });
};
const newContext = async (opts) => { const c = await browser.newContext(opts); c.on("page", watch); return c; };
let failed = false;
try {
  const shot = async (page, name) => {
    await page.waitForLoadState("networkidle").catch(() => {});
    // Resize the viewport to the document height instead of fullPage: keeps the sticky header at the top of the image.
    const vp = page.viewportSize();
    const h = await page.evaluate(() => document.documentElement.scrollHeight);
    await page.setViewportSize({ width: vp.width, height: Math.max(vp.height, h) });
    await page.screenshot({ path: join(OUT, name + ".png") });
    // Layout checks: one column of content cards (only the dashboard stat tiles may sit in a row) and no horizontal overflow.
    const layout = await page.evaluate(() => {
      const cards = [...document.querySelectorAll("main .card:not(.stat)")].map((el) => el.getBoundingClientRect()).filter((r) => r.width > 0);
      let sideBySide = 0;
      for (let i = 0; i < cards.length; i++)
        for (let j = i + 1; j < cards.length; j++) {
          const a = cards[i], b = cards[j];
          if (a.top < b.bottom - 1 && b.top < a.bottom - 1 && (a.right <= b.left + 1 || b.right <= a.left + 1)) sideBySide++;
        }
      const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
      const sections = [...document.querySelectorAll("main h2")].map((h) => h.textContent.trim());
      return { sideBySide, overflow, sections };
    });
    if (layout.sideBySide) problems.push(`layout ${name}: ${layout.sideBySide} pair(s) of content cards side by side`);
    if (layout.overflow) problems.push(`layout ${name}: horizontal overflow`);
    await page.setViewportSize(vp);
    note("screenshot", name + ".png | sections: " + layout.sections.join(" > "));
  };
  const login = async (ctx, login, id) => {
    const r = await ctx.request.post(BASE + "/auth/dev-login", { data: { login, id } });
    if (!r.ok()) throw new Error("dev-login failed: " + r.status());
  };

  // ---- developer ------------------------------------------------------------------------------------------------
  const devCtx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  const dev = await devCtx.newPage();
  await dev.goto("/");
  await shot(dev, "01-home");
  await login(devCtx, "web-flow-dev", "5150");
  await dev.goto("/developer");
  await shot(dev, "02-developer-dashboard");

  const csr = cli("csr", "--handle", "WebFlowDev");
  if (csr.code !== 0) throw new Error("cli csr failed: " + csr.out);
  const csrPath = /CSR written to: (.+)/.exec(csr.out)[1].trim();
  note("cli csr", csrPath);

  const sample = join(tmp, "mod-source.zip");
  writeFileSync(sample, Buffer.concat([Buffer.from("PK\x03\x04"), Buffer.alloc(2048, 7)]));

  await dev.goto("/developer/request");
  await dev.waitForSelector('input[name="cf-turnstile-response"]', { state: "attached", timeout: 30000 });
  await dev.waitForFunction(() => document.querySelector('input[name="cf-turnstile-response"]')?.value, null, { timeout: 30000 });
  note("turnstile", "real test widget rendered and produced a token");
  await dev.setInputFiles("#csrFile", csrPath);
  await dev.fill("#handle", "WebFlowDev");
  await dev.fill("#email", "webflow@example.test");
  await dev.fill("#org", "Web Flow Org");
  await dev.check("#emailInCert", { timeout: 10000 }); // the e-mail opt-in (off by default); ticked so the screenshot shows the checkbox and its explanation
  await dev.fill("#nexus", "webflow_nexus");
  await dev.fill("#github", "webflow-gh");
  await dev.fill("#discord", "webflow.discord");
  await dev.setInputFiles("#sample", sample);
  await shot(dev, "03-request-form");

  await Promise.all([dev.waitForURL(/\/verify$/), dev.click('button[type="submit"]:has-text("Submit request")')]);
  const requestId = /requests\/([0-9a-f-]{36})\/verify/.exec(dev.url())[1];
  note("request created", requestId);
  await shot(dev, "04-verify-email");

  const mail = await (await devCtx.request.get(`/dev/last-email?to=${encodeURIComponent("webflow@example.test")}`)).json();
  const code = /\b(\d{6})\b/.exec(mail.mails.at(-1).text)[1];
  await dev.fill("#code", code);
  await Promise.all([dev.waitForURL(new RegExp(`/developer/requests/${requestId}$`)), dev.click('button:has-text("Verify email")')]);
  note("email verified", "code from the stub mailbox");
  await shot(dev, "05-request-detail-pending");

  // ---- staff ----------------------------------------------------------------------------------------------------
  const staffCtx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 } });
  await login(staffCtx, "memoria-staff-dev", "900000001");
  const staff = await staffCtx.newPage();
  await staff.goto("/admin");
  await shot(staff, "06-admin-dashboard");
  await staff.goto("/admin/pending");
  await shot(staff, "07-admin-pending");
  await staff.goto("/admin/requests?status=pending&q=webflow");
  await shot(staff, "08-admin-requests-filtered");
  await staff.goto(`/admin/requests/${requestId}`);
  await shot(staff, "09-admin-request-detail");

  const dlSample = staff.waitForEvent("download");
  await staff.click('a:has-text("Download source sample")');
  const sampleDl = await dlSample;
  const sampleBytes = readFileSync(await sampleDl.path());
  if (!sampleBytes.equals(readFileSync(sample))) throw new Error("source sample download differs from upload");
  note("source sample", "staff download is byte-identical");

  await staff.fill("#approve-note", "Looks fine in the web flow test");
  await Promise.all([staff.waitForURL(new RegExp(`/admin/requests/${requestId}$`)), staff.click('button:has-text("Approve and issue certificate")')]);
  await shot(staff, "10-admin-request-approved");

  // ---- developer downloads the certificate and installs it ----------------------------------------------------------
  await dev.goto(`/developer/requests/${requestId}`);
  await shot(dev, "11-request-detail-approved");
  const certHref = await dev.getAttribute('a:has-text("Download certificate")', "href");
  const certSerial = /certificates\/([0-9A-Fa-f]+)\/download/.exec(certHref)[1];
  const p7b = await devCtx.request.get(BASE + `/developer/certificates/${certSerial}/download.p7b`);
  if (!p7b.ok() || !(p7b.headers()["content-type"] ?? "").includes("pkcs7")) throw new Error(".p7b download failed: " + p7b.status());
  note(".p7b download", `${(await p7b.body()).length} bytes, ${p7b.headers()["content-type"]}`);
  await dev.goto(`/developer/certificates/${certSerial}`);
  await shot(dev, "11b-certificate-detail-with-staff-ca");
  await dev.goto(`/developer/requests/${requestId}`);
  const dl = dev.waitForEvent("download");
  await dev.click('a:has-text("Download certificate")');
  const download = await dl;
  const certFile = join(tmp, download.suggestedFilename());
  await download.saveAs(certFile);
  note("certificate download", download.suggestedFilename());

  const accept = cli("accept", "--file", certFile);
  note("cli accept --file", `exit ${accept.code}`);
  if (accept.code !== 0) throw new Error(accept.out);
  const sign = cli("sign", dll);
  note("cli sign", `exit ${sign.code}`);
  if (sign.code !== 0) throw new Error(sign.out);
  const v1 = cli("verify", dll);
  note("cli verify (trusted)", `exit ${v1.code} ${/DecisionCode:\s*(\S+)/.exec(v1.out)?.[1]}`);
  if (v1.code !== 0) throw new Error("expected Trusted: " + v1.out);
  const hash = /SHA-256:\s*([0-9a-fA-F]{64})/.exec(v1.out)[1];

  // ---- blocklist, then revoke ----------------------------------------------------------------------------------------------
  await staff.goto("/admin/blocklist");
  await staff.fill("#sha256", hash);
  await staff.fill("#reason", "web flow test: bad build");
  await Promise.all([staff.waitForURL(/\/admin\/blocklist$/), staff.click('button:has-text("Block hash")')]);
  await shot(staff, "12-admin-blocklist");
  const v2 = cli("verify", dll);
  note("cli verify (blocklisted)", `exit ${v2.code} ${/DecisionCode:\s*(\S+)/.exec(v2.out)?.[1]}`);
  if (v2.code !== 4) throw new Error("expected Refuse after blocklisting: " + v2.out);
  await Promise.all([staff.waitForURL(/\/admin\/blocklist$/), staff.click('button:has-text("Remove")')]);
  const v3 = cli("verify", dll);
  note("cli verify (unblocked)", `exit ${v3.code}`);
  if (v3.code !== 0) throw new Error("expected Trusted after removing the block: " + v3.out);

  await staff.goto("/admin/certificates");
  await staff.selectOption('select[name="reason"]', "keyCompromise");
  await Promise.all([staff.waitForURL(/\/admin\/certificates$/), staff.click('button:has-text("Revoke")')]);
  await shot(staff, "13-admin-certificates-revoked");
  const v4 = cli("verify", dll);
  note("cli verify (revoked)", `exit ${v4.code} ${/DecisionCode:\s*(\S+)/.exec(v4.out)?.[1]}`);
  if (v4.code !== 4) throw new Error("expected Refuse after revocation: " + v4.out);
  await staff.goto("/admin/audit");
  await shot(staff, "14-admin-audit-log");

  // ---- error pages --------------------------------------------------------------------------------------------------------------
  const other = await dev.goto("/admin");
  note("developer on /admin", `HTTP ${other.status()}`);
  await shot(dev, "15-403-not-staff");
  const nf = await dev.goto("/does-not-exist");
  note("unknown page", `HTTP ${nf.status()}`);
  await shot(dev, "16-404");
  await dev.goto("/developer");
  await shot(dev, "17-developer-dashboard-with-certificate");

  // ---- new in the 4-tier / roles / block-register release -----------------------------------------------------------------------
  const DUMMY = "XXXX.DUMMY.TOKEN.XXXX";
  const api = async (token, method, path, data) => {
    const r = await fetch(BASE + path, { method, headers: { "content-type": "application/json", authorization: "Bearer " + token }, body: data ? JSON.stringify(data) : undefined });
    const text = await r.text();
    if (!r.ok) throw new Error(`${method} ${path} -> ${r.status} ${text}`);
    return text ? JSON.parse(text) : {};
  };
  const tokenOf = async (ctx, login, id) => (await (await ctx.request.post(BASE + "/auth/dev-login", { data: { login, id } })).json()).token;
  const cliIn = (dir, ...a) => {
    const r = spawnSync(CLI, [...a, "--server", BASE, "--cert-dir", join(tmp, dir)], { encoding: "utf8" });
    return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
  };
  /** CLI csr in its own cert dir -> API submit -> e-mail code from the stub mailbox -> verified. Returns the request id. */
  const submitVerified = async (token, dir, handle, email) => {
    const c = cliIn(dir, "csr", "--handle", handle);
    if (c.code !== 0) throw new Error("cli csr failed: " + c.out);
    const csrPem = readFileSync(/CSR written to: (.+)/.exec(c.out)[1].trim(), "utf8");
    const { id } = await api(token, "POST", "/csr", { csrPem, handle, org: "Web Flow Org", email, turnstileToken: DUMMY });
    const m = await (await fetch(`${BASE}/dev/last-email?to=${encodeURIComponent(email)}`)).json();
    await api(token, "POST", `/csr/${id}/verify-email`, { code: /\b(\d{6})\b/.exec(m.mails.at(-1).text)[1] });
    return id;
  };

  // two staffers, each with their own Staff CA; the staff CAs page
  const staff2Ctx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 } });
  const staff2Tok = await tokenOf(staff2Ctx, "memoria-staff-dev-2", "900000002");
  const staffTok = await tokenOf(staffCtx, "memoria-staff-dev", "900000001");
  const adminCtx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 } });
  const adminTok = await tokenOf(adminCtx, "memoria-admin-dev", "900000003");
  const dev2Ctx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 } });
  const dev2Tok = await tokenOf(dev2Ctx, "web-flow-dev2", "5151");
  const req2 = await submitVerified(dev2Tok, "dev2", "WebFlowDev2", "webflow2@example.test");
  await api(staff2Tok, "POST", `/admin/${req2}/approve`, { reason: "web flow: second staffer" });
  note("second staffer approved", "signed with the second staffer's own Staff CA");
  const idx = await (await fetch(BASE + "/crl/index.json")).json();
  const ca2 = idx.staff.find((s) => s.login === "memoria-staff-dev-2" && s.status === "active");
  if (!ca2) throw new Error("staff CA of the second staffer missing from /crl/index.json");

  const staff2 = await staff2Ctx.newPage();
  await staff.goto("/admin/staff-cas");
  await shot(staff, "20-staff-cas");
  await staff.goto(`/admin/staff-cas/${ca2.serial}`);
  await shot(staff, "21-staff-ca-detail");

  // two-person revoke: staffer 1 proposes (sees the affected developers), the admin (a different person) confirms
  await staff.goto(`/admin/staff-cas/${ca2.serial}/propose-revoke`);
  await shot(staff, "22-staff-ca-propose-revoke");
  await staff.fill("#reason", "web flow test: simulated abuse");
  await Promise.all([staff.waitForURL(new RegExp(`/admin/staff-cas/${ca2.serial}$`)), staff.click('button:has-text("Propose revocation")')]);
  await shot(staff, "23-staff-ca-revoke-proposed");
  const admin = await adminCtx.newPage();
  await admin.goto("/admin/staff-cas");
  await shot(admin, "24-staff-cas-confirm-revoke");
  await Promise.all([admin.waitForURL(/\/admin\/staff-cas/), admin.click('button:has-text("Confirm: revoke this staff CA")')]);
  await shot(admin, "25-staff-ca-revoked");
  const idx2 = await (await fetch(BASE + "/crl/index.json")).json();
  if (idx2.staff.find((s) => s.serial === ca2.serial)?.status !== "revoked") throw new Error("staff CA not revoked after confirmation");
  note("two-person revoke", "proposed by staffer 1, confirmed by the admin, staff CA is revoked");
  await staff2.goto("/admin/staff-cas");
  await shot(staff2, "26-staff-cas-staffer-2-view");

  // admin Users page: list, search, role change with flash
  await admin.goto("/admin/users");
  await shot(admin, "27-admin-users");
  await admin.goto("/admin/users?q=web-flow");
  await Promise.all([admin.waitForURL(/\/admin\/users/), (async () => { await admin.selectOption("#role-5150", "staff"); await admin.click('form[action="/admin/users/5150/role"] button:has-text("Save")'); })()]);
  await shot(admin, "28-admin-users-role-changed");
  const promoted = await (await dev.request.get(BASE + "/admin/pending", { headers: { accept: "application/json" } })).status();
  if (promoted !== 200) throw new Error("the promoted user should reach /admin/pending, got " + promoted);
  note("role change", "web-flow-dev promoted to staff and can reach /admin");
  await admin.selectOption("#role-5150", "user");
  await Promise.all([admin.waitForURL(/\/admin\/users/), admin.click('form[action="/admin/users/5150/role"] button:has-text("Save")')]);
  const demoted = await (await dev.request.get(BASE + "/admin/pending", { headers: { accept: "application/json" } })).status();
  if (demoted !== 403) throw new Error("the demoted user should get 403, got " + demoted);
  note("role change", "demoted again, access removed immediately");

  // developer block register: preview lists the certificates, revoke-all ticked, then the register and the blocked developer's view
  await staff.goto("/admin/blocked");
  await shot(staff, "29-blocked-developers-empty");
  await staff.fill("#block-id", "5151");
  await Promise.all([staff.waitForURL(/\/admin\/blocked\/preview/), staff.click('button:has-text("Continue")')]);
  await staff.fill("#bd-reason", "web flow test: abusive behaviour");
  await staff.check("#bd-show");
  await staff.check("#bd-revoke");
  await shot(staff, "30-block-developer-form");
  await Promise.all([staff.waitForURL(/\/admin\/blocked$/), staff.click('button:has-text("Block developer")')]);
  await staff.fill("#block-email", "Bad.Person@Example.test");
  await staff.fill("#be-reason", "web flow test: reuses a blocked person's email");
  await Promise.all([staff.waitForURL(/\/admin\/blocked$/), staff.click('button:has-text("Block email")')]);
  await shot(staff, "31-blocked-developers-list");
  const dev2 = await dev2Ctx.newPage();
  const blockedView = await dev2.goto("/developer/request");
  note("blocked developer opens the request form", `HTTP ${blockedView.status()}`);
  await shot(dev2, "32-blocked-developer-view");
  const blockedPost = await fetch(BASE + "/csr", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + dev2Tok }, body: JSON.stringify({ csrPem: "x", handle: "X", email: "x@example.test", turnstileToken: DUMMY }) });
  if (blockedPost.status !== 403) throw new Error("a blocked developer must get 403 on POST /csr, got " + blockedPost.status);
  await staff.goto("/admin/developers/5151");
  await shot(staff, "33-admin-developer-view-blocked");

  // developer self-revocation: confirmation page, then the revoked state
  const dev3Ctx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 } });
  const dev3Tok = await tokenOf(dev3Ctx, "web-flow-dev3", "5152");
  const req3 = await submitVerified(dev3Tok, "dev3", "WebFlowDev3", "webflow3@example.test");
  const ap3 = await api(staffTok, "POST", `/admin/${req3}/approve`, { reason: "web flow: self-revoke subject" });
  const dev3 = await dev3Ctx.newPage();
  await dev3.goto("/developer");
  await shot(dev3, "34-developer-dashboard-revoke-button");
  await dev3.goto(`/developer/certificates/${ap3.serial}/revoke`);
  await shot(dev3, "35-self-revoke-confirmation");
  await dev3.check('input[name="reason"][value="keyCompromise"]');
  await dev3.fill("#note", "web flow test: laptop stolen");
  await Promise.all([dev3.waitForURL(new RegExp(`/developer/certificates/${ap3.serial}$`)), dev3.click('button:has-text("Revoke permanently")')]);
  await shot(dev3, "36-self-revoked-certificate");
  await dev3.goto("/developer");
  await shot(dev3, "37-developer-dashboard-after-self-revoke");
  const sel = await fetch(BASE + "/crl/index.json").then((r) => r.json());
  note("self-revoke", `certificate ${ap3.serial} revoked by its owner; index lists ${sel.staff.length} staff CA(s)`);
  await staff.goto("/admin/audit");
  await shot(staff, "38-admin-audit-log-new-actions");

  // a light-theme pass of the dashboard to check contrast in both schemes
  const lightCtx = await newContext({ baseURL: BASE, viewport: { width: 1280, height: 800 }, colorScheme: "light" });
  await login(lightCtx, "memoria-staff-dev", "900000001");
  const light = await lightCtx.newPage();
  await light.goto("/admin");
  await shot(light, "18-admin-dashboard-light");
  const mobileCtx = await newContext({ baseURL: BASE, viewport: { width: 390, height: 844 } });
  await login(mobileCtx, "memoria-staff-dev", "900000001");
  const mobile = await mobileCtx.newPage();
  await mobile.goto(`/admin/requests/${requestId}`);
  await shot(mobile, "19-admin-request-detail-mobile");
  const mobileDevCtx = await newContext({ baseURL: BASE, viewport: { width: 390, height: 844 } });
  await login(mobileDevCtx, "web-flow-dev4", "5153");
  const mobileDev = await mobileDevCtx.newPage();
  await mobileDev.goto("/developer/request");
  await mobileDev.waitForSelector('input[name="cf-turnstile-response"]', { state: "attached", timeout: 30000 }).catch(() => {});
  await shot(mobileDev, "19b-request-form-mobile");
} catch (e) {
  failed = true;
  console.error("WEB FLOW FAILED:", e);
} finally {
  await browser.close();
  try { cli("cleanup", "--yes"); } catch { /* best effort */ }
  rmSync(tmp, { recursive: true, force: true });
}
writeFileSync(join(OUT, "web-flow-log.json"), JSON.stringify(results, null, 2));
console.log(failed ? "WEB FLOW FAILED" : "WEB FLOW PASSED");
process.exit(failed ? 1 : 0);
