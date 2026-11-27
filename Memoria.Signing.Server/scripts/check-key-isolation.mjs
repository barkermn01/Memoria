// Fails (exit 1) if the Issuing CA key could reach the API Worker, or if the signing Worker is publicly exposed.
// Run: npm run check:isolation
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const KEY = "ISSUING_CA_KEY";
const problems = [];

const stripJsonc = (s) => s.replace(/("(?:[^"\\]|\\.)*")|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m, str) => str ?? "");
const read = (p) => readFileSync(join(root, p), "utf8");
const walk = (dir) =>
  readdirSync(join(root, dir)).flatMap((n) => {
    const rel = join(dir, n);
    return statSync(join(root, rel)).isDirectory() ? walk(rel) : [rel];
  });

// 1. API Worker: no key anywhere in its config, secrets files or sources; no container/DO.
const api = JSON.parse(stripJsonc(read("wrangler.jsonc")));
if (JSON.stringify(api).includes(KEY)) problems.push(`wrangler.jsonc mentions ${KEY}`);
if (api.containers?.length) problems.push("wrangler.jsonc (API Worker) declares containers");
if (api.durable_objects?.bindings?.length) problems.push("wrangler.jsonc (API Worker) declares durable objects");
for (const f of readdirSync(root).filter((n) => n.startsWith(".dev.vars"))) {
  if (read(f).includes(KEY)) problems.push(`${f} (API Worker secrets) contains ${KEY}`);
}
for (const f of walk("src")) {
  if (read(f).includes(KEY)) problems.push(`${f} (API Worker source) references ${KEY}`);
}
if (!api.services?.some((s) => s.binding === "SIGNER" && s.service === "memoria-signing-ca")) {
  problems.push("API Worker lacks the SIGNER service binding to memoria-signing-ca");
}

// 2. Signing Worker: not publicly reachable.
const sig = JSON.parse(stripJsonc(read("signing-worker/wrangler.jsonc")));
if (sig.name !== "memoria-signing-ca") problems.push(`signing worker name is ${sig.name}`);
if (sig.workers_dev !== false) problems.push("signing worker must set workers_dev=false");
if (sig.preview_urls !== false) problems.push("signing worker must set preview_urls=false");
for (const k of ["routes", "route", "triggers", "assets"]) if (sig[k] !== undefined) problems.push(`signing worker must not set ${k}`);
if (JSON.stringify(sig).includes(KEY)) problems.push("signing wrangler.jsonc must not embed the key (use secrets)");
if (existsSync(join(root, "signing-worker/.dev.vars")) && !read("signing-worker/.dev.vars").includes(KEY)) {
  problems.push("signing-worker/.dev.vars exists but has no key");
}

if (problems.length) {
  console.error("KEY ISOLATION CHECK FAILED:\n - " + problems.join("\n - "));
  process.exit(1);
}
console.log("key isolation OK: API Worker has no CA key/container/DO; signing Worker has no public exposure.");
