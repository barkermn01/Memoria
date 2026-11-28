// Fails (exit 1) if the Issuing CA key could reach the API Worker, or if the signing Worker is publicly exposed.
// Run: npm run check:isolation
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const KEY = "ISSUING_CA_KEY";
const KEK = "STAFF_CA_KEK";
const problems = [];

const stripJsonc = (s) => s.replace(/("(?:[^"\\]|\\.)*")|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m, str) => str ?? "");
const read = (p) => readFileSync(join(root, p), "utf8");
const walk = (dir) =>
  readdirSync(join(root, dir)).flatMap((n) => {
    const rel = join(dir, n);
    return statSync(join(root, rel)).isDirectory() ? walk(rel) : [rel];
  });

// Every config section that can exist: top level plus env.production (and any other named env).
const sections = (cfg) => [["top level", cfg], ...Object.entries(cfg.env ?? {}).map(([n, c]) => [`env.${n}`, c])];

// 1. API Worker: no CA key / KEK anywhere in its config, secrets files or sources; no container/DO/exports at ANY level.
const api = JSON.parse(stripJsonc(read("wrangler.jsonc")));
for (const needle of [KEY, KEK]) if (JSON.stringify(api).includes(needle)) problems.push(`wrangler.jsonc mentions ${needle}`);
for (const [where, c] of sections(api)) {
  if (c.containers?.length) problems.push(`wrangler.jsonc (API Worker, ${where}) declares containers`);
  if (c.durable_objects?.bindings?.length) problems.push(`wrangler.jsonc (API Worker, ${where}) declares durable objects`);
  if (c.exports !== undefined) problems.push(`wrangler.jsonc (API Worker, ${where}) declares exports (Durable Object classes)`);
}
for (const f of readdirSync(root).filter((n) => n.startsWith(".dev.vars"))) {
  for (const needle of [KEY, KEK]) if (read(f).includes(needle)) problems.push(`${f} (API Worker secrets) contains ${needle}`);
}
for (const f of walk("src")) {
  for (const needle of [KEY, KEK]) if (read(f).includes(needle)) problems.push(`${f} (API Worker source) references ${needle}`);
  // The API Worker only ever sends a staff CA SERIAL; private key material has no business in its sources.
  if (/\b(keyPem|caKeyPem)\b/.test(read(f))) problems.push(`${f} (API Worker source) references CA private key fields (keyPem/caKeyPem)`);
}
for (const [where, c] of sections(api)) {
  if (!c.services?.some((s) => s.binding === "SIGNER" && s.service === "memoria-signing-ca") && (where === "top level" || c.services)) {
    problems.push(`API Worker (${where}) lacks the SIGNER service binding to memoria-signing-ca`);
  }
}

// 2. Signing Worker: not publicly reachable, at the top level AND in env.production; secrets only in secrets.
const sig = JSON.parse(stripJsonc(read("signing-worker/wrangler.jsonc")));
if (sig.name !== "memoria-signing-ca") problems.push(`signing worker name is ${sig.name}`);
for (const [where, c] of sections(sig)) {
  if (where === "top level" || c.workers_dev !== undefined) if (c.workers_dev !== false) problems.push(`signing worker (${where}) must set workers_dev=false`);
  if (where === "top level" || c.preview_urls !== undefined) if (c.preview_urls !== false) problems.push(`signing worker (${where}) must set preview_urls=false`);
  for (const k of ["routes", "route", "triggers", "assets"]) if (c[k] !== undefined) problems.push(`signing worker (${where}) must not set ${k}`);
  if (c.send_email !== undefined || c.r2_buckets !== undefined || c.d1_databases !== undefined || c.kv_namespaces !== undefined) problems.push(`signing worker (${where}) must not have email/R2/D1/KV bindings`);
}
for (const needle of [KEY, KEK]) if (JSON.stringify(sig).includes(needle)) problems.push(`signing wrangler.jsonc must not embed ${needle} (use secrets)`);
if (!/STAFF_CA_KEK_B64\s*:\s*string/.test(read("signing-worker/src/env.ts"))) problems.push("signing-worker/src/env.ts must declare the STAFF_CA_KEK_B64 secret");
if (existsSync(join(root, "signing-worker/.dev.vars"))) {
  const dv = read("signing-worker/.dev.vars");
  if (!dv.includes(KEY)) problems.push("signing-worker/.dev.vars exists but has no Issuing CA key");
  if (!dv.includes("STAFF_CA_KEK_B64")) problems.push("signing-worker/.dev.vars exists but has no STAFF_CA_KEK_B64");
}
// 2b. The operation allowlist is exactly the same set in the Worker front door and the Durable Object, and CA material is never accepted from callers.
{
  const EXPECT = ["create-staff-ca", "generate-crl", "sign-blob", "sign-csr", "validate-csr"];
  const grab = (src, re) => [...new Set([...src.matchAll(re)].map((m) => m[1]))].sort();
  const front = grab(read("signing-worker/src/index.ts"), /"\/internal\/([a-z-]+)"/g);
  const dob = grab(read("signing-worker/src/container.ts").split("const ALLOWED")[1]?.split("]);")[0] ?? "", /POST \/internal\/([a-z-]+)"/g);
  if (JSON.stringify(front) !== JSON.stringify(EXPECT)) problems.push(`signing-worker/src/index.ts OPERATIONS is ${front.join(",")} (expected ${EXPECT.join(",")})`);
  if (JSON.stringify(dob) !== JSON.stringify(EXPECT)) problems.push(`signing-worker/src/container.ts ALLOWED is ${dob.join(",")} (expected ${EXPECT.join(",")})`);
  const ops = read("signing-worker/src/ops.ts");
  if (!/FORBIDDEN_FIELDS = \["ca", "keyPem", "caKeyPem"\]/.test(ops)) problems.push("signing-worker/src/ops.ts must reject caller-supplied ca / keyPem / caKeyPem");
  if (!/assertNoCaMaterial\(b\)/.test(ops)) problems.push("signing-worker/src/ops.ts prepare() no longer rejects caller-supplied CA material");
}
// 3. STUB gate: the only remaining stub is POST /auth/dev-login (automated E2E), and it must stay gated.
const authSrc = read("src/auth.ts");
{
  const m = /function devLogin\([^)]*\)[^{]*\{\s*if \(!devStubEnabled\(env\)\) throw new HttpError\(404[^;]*;\s*if \(!e2eStubEnabled\(env\)\) throw new HttpError\(404/.exec(authSrc);
  if (!m) problems.push("devLogin in src/auth.ts is not gated by devStubEnabled(env) and e2eStubEnabled(env)");
}
const allSrc = walk("src").filter((f) => /\.tsx?$/.test(f)).map((f) => ({ f, s: read(f) }));
if (/devLoginPage|renderDevLoginPage/.test(allSrc.map((x) => x.s).join("\n"))) problems.push("the interactive STUB login page must not exist");
const devstub = read("src/devstub.ts");
if (!/DEV_STUB === "1" && env\.ENVIRONMENT === "development"/.test(devstub)) problems.push("devStubEnabled no longer requires DEV_STUB=1 and ENVIRONMENT=development");
if (!/assertStubConfigSafe[^{]*\{\s*if \(\(env\.DEV_STUB \|\| env\.E2E_STUB_EMAIL\) && env\.ENVIRONMENT !== "development"\)/.test(devstub)) problems.push("assertStubConfigSafe no longer refuses stubs outside development");
const emailSrc = read("src/email.ts");
if (!/export function createEmailSender[^{]*\{\s*if \(e2eStubEnabled\(env\)\) return new StubEmailSender/.test(emailSrc)) problems.push("StubEmailSender must be selected only via e2eStubEnabled(env)");
// 4. Email: the send_email binding belongs to the API Worker only; stub switches never in committed config (any environment).
if (!api.send_email?.some((b) => b.name === "EMAIL")) problems.push("API Worker lacks the send_email binding EMAIL");
if (api.send_email?.some((b) => b.remote)) problems.push("send_email must not be remote:true in the PoC");
if (/\bEMAIL\b/.test(read("signing-worker/src/env.ts"))) problems.push("signing Worker must not have an email binding");
for (const [where, c] of sections(api)) if (/DEV_STUB|E2E_STUB_EMAIL/.test(JSON.stringify(c.vars ?? {}))) problems.push(`wrangler.jsonc (${where}) vars must not set DEV_STUB / E2E_STUB_EMAIL`);
const prodCfg = api.env?.production;
if (prodCfg && prodCfg.vars?.ENVIRONMENT !== "production") problems.push("wrangler.jsonc env.production must set ENVIRONMENT=production");
if (existsSync(join(root, ".dev.vars.example")) && /^\s*(DEV_STUB|E2E_STUB_EMAIL)\s*=/m.test(read(".dev.vars.example"))) problems.push(".dev.vars.example must not enable the stubs");
if (/RESEND_API_KEY|api\.resend\.com|from "resend"|resend\.com/i.test(JSON.stringify(api) + walk("src").map(read).join("\n"))) problems.push("Resend must be gone from the API Worker");

// 5. Source samples (R2) belong to the API Worker only; the signing Worker has no storage bindings.
if (!api.r2_buckets?.some((b) => b.binding === "SAMPLES")) problems.push("API Worker lacks the R2 binding SAMPLES");
if (api.r2_buckets?.some((b) => b.remote || b.experimental_remote)) problems.push("r2_buckets must not be remote in the PoC");
if (/SAMPLES/.test(read("signing-worker/src/env.ts"))) problems.push("signing Worker env must not reference SAMPLES");

// 6. Roles live in the database. BOOTSTRAP_ADMIN_GITHUB_IDS (numeric ids) only seeds admins; STAFF_GITHUB_IDS is gone everywhere.
{
  const ids = api.vars?.BOOTSTRAP_ADMIN_GITHUB_IDS;
  if (!Array.isArray(ids) || !ids.length || !ids.every((x) => Number.isSafeInteger(x) && x > 0)) problems.push("wrangler.jsonc vars.BOOTSTRAP_ADMIN_GITHUB_IDS must be a non-empty JSON array of positive integers");
  if (api.vars && "STAFF_GITHUB_LOGINS" in api.vars) problems.push("STAFF_GITHUB_LOGINS must be gone: identity is the numeric GitHub id");
  for (const { f, s } of allSrc) if (/STAFF_GITHUB_LOGINS|STAFF_GITHUB_IDS/.test(s)) problems.push(`${f} still references STAFF_GITHUB_LOGINS / STAFF_GITHUB_IDS`);
  for (const f of ["wrangler.jsonc", ".dev.vars.example", "signing-worker/wrangler.jsonc"]) if (existsSync(join(root, f)) && /STAFF_GITHUB_IDS/.test(read(f))) problems.push(`${f} still references STAFF_GITHUB_IDS`);
}

// 6b. Production private material can never be committed (gitignore guard) and no private key is tracked under pki/.
{
  const ignored = (p) => {
    try { execFileSync("git", ["-C", root, "check-ignore", "-q", p], { stdio: "ignore" }); return true; } catch { return false; }
  };
  for (const p of ["pki/production/root.key.pem", "pki/production/issuing.key.pem", "pki/production/private/x", "backup.kek", "secret.enc", "x.p12", "x.pfx", "ceremony-1/root.key", "dist/x.zip", "keys/root.key.pem"]) {
    if (!ignored(p)) problems.push(`git does not ignore ${p}: production private material could be committed`);
  }
  try {
    const tracked = execFileSync("git", ["-C", root, "ls-files", "pki"], { encoding: "utf8" }).split(/\r?\n/).filter(Boolean);
    for (const f of tracked) if (/key|\.kek|\.enc|\.pfx|\.p12/i.test(f.split("/").pop())) problems.push(`${f} is tracked under pki/ but looks like private material`);
  } catch { /* not a git checkout */ }
}
// 6c. Production selects the PRODUCTION PKI documents. wrangler forbids `alias` in an environment, so tools/deploy.ps1 passes --alias; both Workers
// fail closed if a production deployment bundled the TEST PKI. No dev/stub flags and no real ids/secrets in committed production config.
{
  for (const [name, cfg] of [["API Worker", api], ["signing Worker", sig]]) {
    const p = cfg.env?.production;
    if (!p) { problems.push(`${name} has no env.production`); continue; }
    if (p.alias !== undefined) problems.push(`${name} env.production must not set alias (wrangler rejects it; tools/deploy.ps1 passes --alias)`);
    if (p.vars?.ENVIRONMENT !== "production") problems.push(`${name} env.production must set vars.ENVIRONMENT=production`);
    if (!/^http:\/\/pki\.memoria\.modcdn\.win$/.test(p.vars?.PKI_BASE_URL ?? "")) problems.push(`${name} env.production PKI_BASE_URL must be http://pki.memoria.modcdn.win`);
  }
  const deploy = existsSync(join(root, "tools/deploy.ps1")) ? read("tools/deploy.ps1") : "";
  if ((deploy.match(/--alias/g) ?? []).length < 4 || !/production-pki\.ts/.test(deploy)) problems.push("tools/deploy.ps1 must pass --alias memoria-pki:<production-pki.ts> for the dry runs and both deploys");
  if (!/pkiKind: "test" \| "production" = "test"/.test(read("pki/test-pki.ts"))) problems.push("pki/test-pki.ts must export pkiKind = \"test\"");
  if (!/pkiKind: "test" \| "production" = "production"/.test(read("pki/production/production-pki.ts"))) problems.push("pki/production/production-pki.ts must export pkiKind = \"production\"");
  if (!/assertPkiMatchesEnvironment\(c\.env\)/.test(read("src/index.ts"))) problems.push("src/index.ts must call assertPkiMatchesEnvironment (production Worker must refuse the TEST PKI)");
  if (!/pkiKind !== "production"/.test(read("signing-worker/src/container.ts"))) problems.push("signing-worker/src/container.ts must refuse to start with the TEST PKI in production");
  const prodApi = api.env?.production;
  if (prodApi && !prodApi.send_email?.some((b) => b.name === "EMAIL" && !b.remote)) problems.push("API Worker env.production needs the send_email binding EMAIL");
  if (prodApi && !prodApi.services?.some((s) => s.binding === "SIGNER" && s.service === "memoria-signing-ca")) problems.push("API Worker env.production lacks the SIGNER service binding");
  if (JSON.stringify(prodApi?.vars?.BOOTSTRAP_ADMIN_GITHUB_IDS) !== "[37368]") problems.push("API Worker env.production BOOTSTRAP_ADMIN_GITHUB_IDS must be [37368]");
  if (/(GITHUB_CLIENT_SECRET|TURNSTILE_SECRET|ISSUING_CA_KEY|STAFF_CA_KEK)/.test(JSON.stringify(prodApi ?? {}))) problems.push("API Worker env.production must not contain secrets (they are uploaded by deploy.ps1)");
}
// 7. Never render untrusted data as raw HTML.
for (const { f, s } of allSrc) {
  if (/dangerouslySetInnerHTML|\braw\(|\binnerHTML\b/.test(s)) problems.push(`${f} uses raw HTML (dangerouslySetInnerHTML / raw() / innerHTML)`);
  if (/<style[\s>]/.test(s) && f.endsWith(".tsx")) problems.push(`${f} has an inline <style> (CSP is style-src 'self')`);
  if (/\sstyle=\{?["'{]/.test(s) && f.endsWith(".tsx")) problems.push(`${f} has an inline style attribute (CSP is style-src 'self')`);
}

if (problems.length) {
  console.error("KEY ISOLATION CHECK FAILED:\n - " + problems.join("\n - "));
  process.exit(1);
}
console.log("key isolation OK: API Worker has no CA key/KEK/container/DO; signing Worker has no public exposure, a fixed op allowlist and sealed staff keys; roles are DB-backed; private material is gitignored; HTML-safety checks pass.");
