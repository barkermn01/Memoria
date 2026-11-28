// Shared helpers for the Worker unit tests: esbuild bundle loader, fake KV / R2 / D1 (real SQLite via node:sqlite, applying
// migrations/*.sql), fake SIGNER service binding, fake Cloudflare Email binding, a fetch mock and a tiny DER builder for CSRs.
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { build } from "esbuild";

export const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cache = join(root, "node_modules", ".cache-ui-test");

/**
 * Bundles a TS/TSX entry with esbuild (tsconfig supplies the hono/jsx settings) and imports the result.
 * `opts.pkiKind: "production"` aliases `memoria-pki` to a shim that re-exports the TEST documents but reports pkiKind "production",
 * so tests can exercise ENVIRONMENT=production (a production Worker that bundled the real TEST module refuses to serve).
 */
export async function load(entry, name, opts = {}) {
  const outfile = join(cache, name);
  let pki = join(root, "pki", "test-pki.ts");
  if (opts.pkiKind === "production") {
    mkdirSync(cache, { recursive: true });
    pki = join(cache, "production-kind-pki.ts");
    const p = (f) => JSON.stringify(join(root, "pki", f).replaceAll("\\", "/"));
    writeFileSync(pki, `import issuingCertPem from ${p("issuing.crt.pem")};\nimport rootCertPem from ${p("root.crt.pem")};\nimport rootCrlPem from ${p("root.crl.pem")};\nexport const pkiKind = "production";\nexport { issuingCertPem, rootCertPem, rootCrlPem };\n`);
  }
  await build({
    entryPoints: [join(root, entry)], bundle: true, format: "esm", platform: "neutral", outfile, logLevel: "silent",
    loader: { ".pem": "text" }, mainFields: ["module", "main"], conditions: ["workerd", "worker", "browser"],
    // The Worker imports the PKI documents through `memoria-pki/*` aliases (wrangler.jsonc `alias`); tests use the TEST PKI.
    alias: { "memoria-pki": pki },
  });
  return import(pathToFileURL(outfile).href);
}

export function fakeKv(initial = {}) {
  const m = new Map(Object.entries(initial));
  const ttl = new Map();
  return {
    m, ttl,
    get: async (k) => m.get(k) ?? null,
    put: async (k, v, o) => { m.set(k, v); if (o?.expirationTtl) ttl.set(k, o.expirationTtl); },
    delete: async (k) => { m.delete(k); ttl.delete(k); },
  };
}

export function fakeR2() {
  const objects = new Map();
  return {
    objects,
    put: async (key, value, opts) => { objects.set(key, { bytes: new Uint8Array(value instanceof ArrayBuffer ? value : await new Response(value).arrayBuffer()), opts }); },
    get: async (key) => {
      const o = objects.get(key);
      return o ? { body: new Blob([o.bytes]).stream(), size: o.bytes.length } : null;
    },
    delete: async (key) => { objects.delete(key); },
  };
}

/** D1 look-alike on a real in-memory SQLite database with every migration applied in order. */
export function fakeD1() {
  const db = new DatabaseSync(":memory:");
  const dir = join(root, "migrations");
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".sql")).sort()) db.exec(readFileSync(join(dir, f), "utf8"));
  const plain = (r) => (r ? { ...r } : null);
  const stmt = (sql, params = []) => ({
    bind: (...p) => stmt(sql, p),
    run: async () => { const r = db.prepare(sql).run(...params); return { success: true, meta: { changes: Number(r.changes) } }; },
    first: async () => plain(db.prepare(sql).get(...params)),
    all: async () => ({ results: db.prepare(sql).all(...params).map(plain) }),
  });
  return {
    db,
    prepare: (sql) => stmt(sql),
    batch: async (stmts) => {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
    rows: (sql, ...p) => db.prepare(sql).all(...p).map(plain),
  };
}

// ---- DER / CSR -----------------------------------------------------------------------------------------------
const lenBytes = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag, ...lenBytes(body.length)]), body]);
};
const oid = (bytes) => tlv(0x06, Buffer.from(bytes));
/** A structurally valid PKCS#10 (P-256 key, dummy signature): enough for the Worker's display parser and the fake container. */
export function makeCsrPem(cn = "Test Handle") {
  const spki = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" });
  const name = tlv(0x30, tlv(0x31, tlv(0x30, oid([0x55, 0x04, 0x03]), tlv(0x0c, Buffer.from(cn)))));
  const info = tlv(0x30, tlv(0x02, Buffer.from([0])), name, spki, tlv(0xa0));
  const sigAlg = tlv(0x30, oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const csr = tlv(0x30, info, sigAlg, tlv(0x03, Buffer.from([0]), randomBytes(8)));
  const b64 = csr.toString("base64").match(/.{1,64}/g).join("\n");
  return { pem: `-----BEGIN CERTIFICATE REQUEST-----\n${b64}\n-----END CERTIFICATE REQUEST-----\n`, spki: Buffer.from(spki) };
}

// ---- service bindings -----------------------------------------------------------------------------------------
/** A "certificate" whose body is valid base64 (so the Worker can turn it into DER for .crt / .p7b responses). */
export const fakeCertPem = (label) => `-----BEGIN CERTIFICATE-----\n${Buffer.from(label).toString("base64")}\n-----END CERTIFICATE-----\n`;

/**
 * Fake signing Worker. Records every call and, like the real one, refuses anything that carries CA material (`ca`, `keyPem`, `caKeyPem`):
 * the API Worker must only ever send the staff CA SERIAL.
 */
export function fakeSigner() {
  const calls = [];
  let n = 0x1000;
  let staffN = 0;
  const walk = (o) => (o && typeof o === "object" ? Object.entries(o).some(([k, v]) => ["ca", "keyPem", "caKeyPem"].includes(k) || walk(v)) : false);
  const signer = {
    calls,
    /** Number of upcoming generate-crl calls that fail with 502 (simulates the signing container being unavailable). */
    failCrl: 0,
    staffCas: new Map(),
    fetch: async (req) => {
      const path = new URL(req.url).pathname;
      const body = await req.json();
      calls.push({ path, body });
      const ok = (o) => Response.json(o);
      if (walk(body)) return Response.json({ error: "CA material is not accepted from the API Worker" }, { status: 400 });
      if (path === "/internal/validate-csr") {
        if (/BADCSR/.test(body.csrPem)) return Response.json({ error: "not a valid CSR" }, { status: 400 });
        return ok({ publicKeyPem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" });
      }
      if (path === "/internal/create-staff-ca") {
        const serial = "5CA" + (++staffN).toString(16).toUpperCase().padStart(5, "0") + "00";
        return ok({
          serial, certPem: fakeCertPem("STAFFCA" + serial),
          notBefore: "2026-01-01T00:00:00.000Z", notAfter: "2056-01-01T00:00:00.000Z", publicKeyPem: "STAFFPUB",
        });
      }
      if (path === "/internal/sign-csr") {
        if (!/^[0-9A-F]{2,40}$/.test(body.staffCaSerial ?? "")) return Response.json({ error: "staffCaSerial is required." }, { status: 400 });
        const serial = (n++).toString(16).toUpperCase().padStart(8, "0");
        return ok({
          serial, certPem: fakeCertPem("CERT" + serial),
          notBefore: "2026-01-01T00:00:00.000Z", notAfter: "2046-01-01T00:00:00.000Z", publicKeyPem: body.csrPem.includes("PUBFROM:") ? /PUBFROM:(\S+)/.exec(body.csrPem)[1] : "PUB",
        });
      }
      if (path === "/internal/generate-crl" && signer.failCrl > 0) { signer.failCrl--; return Response.json({ error: "container unavailable" }, { status: 502 }); }
      if (path === "/internal/generate-crl")
        return ok({ crlPem: `-----BEGIN X509 CRL-----\n${Buffer.from(`CRL-${body.issuer}-${body.staffCaSerial ?? "issuing"}-${body.crlNumber}`).toString("base64")}\n-----END X509 CRL-----\n` });
      if (path === "/internal/sign-blob") return ok({ signatureB64: "AAAA" });
      return Response.json({ error: "unknown" }, { status: 404 });
    },
  };
  return signer;
}
export function fakeEmail() {
  const sent = [];
  return { sent, send: async (m) => { sent.push(m); return { messageId: "<id@x>" }; } };
}

/** Last verification code emailed to `to`. */
export const lastCode = (e, to) => {
  const mail = [...e.EMAIL.sent].reverse().find((m) => m.to === to && /\b\d{6}\b/.test(m.text));
  return mail ? /\b(\d{6})\b/.exec(mail.text)[1] : null;
};

/** The staffer most tests sign in as: a staff ROLE in the database (signIn defaults this id to role "staff"). */
export const STAFF_ID = 4242;
export const env = (o = {}) => ({
  ENVIRONMENT: "development", PUBLIC_BASE_URL: "http://localhost:8787", BOOTSTRAP_ADMIN_GITHUB_IDS: [37368], PKI_BASE_URL: "http://localhost:8787",
  TURNSTILE_SITE_KEY: "1x00000000000000000000AA",
  GITHUB_CLIENT_ID: "Iv1.testclientid", GITHUB_CLIENT_SECRET: "test-secret", EMAIL_FROM: "Memoria Signing <noreply@example.com>",
  TURNSTILE_SECRET: "1x0000000000000000000000000000000AA",
  KV: fakeKv(), DB: fakeD1(), SAMPLES: fakeR2(), SIGNER: fakeSigner(), EMAIL: fakeEmail(), ...o,
});

/** Seeds (or updates) a developers row with a role. */
export async function setRoleRow(e, id, login, role) {
  await e.DB.prepare(
    "INSERT INTO developers (id, github_login, created_at, role) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE SET github_login = excluded.github_login, role = excluded.role",
  ).bind(String(id), login, new Date().toISOString(), role).run();
}

/**
 * Creates a server-side session (and the developers row the FKs need). `role` is stored in the database (the only place roles live);
 * when omitted STAFF_ID is staff and everybody else a plain user. Returns request headers carrying the cookie.
 */
export async function signIn(e, { id, login, role }, extra = {}) {
  const token = randomBytes(32).toString("hex");
  await e.KV.put(`session:${token}`, JSON.stringify({ githubId: String(id), login, created: new Date().toISOString() }));
  const existing = e.DB.rows("SELECT role FROM developers WHERE id = ?1", String(id))[0];
  await setRoleRow(e, id, login, role ?? existing?.role ?? (Number(id) === STAFF_ID ? "staff" : "user"));
  return { cookie: `memoria_session=${token}`, accept: "text/html", ...extra };
}
export const makeCall = (worker) => (e, path, init = {}) => worker.fetch(new Request("http://localhost:8787" + path, init), e);

/** Replaces global fetch for the duration of a test: Turnstile siteverify + GitHub endpoints. Returns restore(). */
export function mockFetch({ github } = {}) {
  const real = globalThis.fetch;
  const log = [];
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    log.push(u);
    if (u === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      // Cloudflare's documented test secrets: 1x...AA always passes, 2x...AA always fails.
      const secret = init.body.get("secret");
      return Response.json(secret.startsWith("1x") ? { success: true } : { success: false, "error-codes": ["invalid-input-response"] });
    }
    if (github && u === "https://github.com/login/oauth/access_token") return Response.json({ access_token: "gho_fake" });
    if (github && u === "https://api.github.com/user") return Response.json({ id: github.id, login: github.login });
    throw new Error("unexpected fetch " + u);
  };
  const restore = () => { globalThis.fetch = real; };
  restore.log = log;
  return restore;
}

export function multipart(fields, files = {}) {
  const f = new FormData();
  for (const [k, v] of Object.entries(fields)) if (v !== undefined) f.set(k, v);
  for (const [k, v] of Object.entries(files)) f.set(k, new File([v.bytes], v.name, { type: v.type ?? "application/octet-stream" }));
  return f;
}
