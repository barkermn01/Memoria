// Memoria signing service (runs inside the Cloudflare Container).
//
// INTERNAL ONLY. The Worker never exposes these routes; it forwards only the exact paths below
// through the SigningContainer Durable Object. This process holds the Issuing CA private key.
// All cryptography is done by the OpenSSL binary installed in the image; this file only validates
// input and orchestrates `openssl` invocations. ECDSA P-256 / SHA-256 everywhere.
//
// Routes:
//   GET  /health
//   POST /internal/validate-csr    { csrPem }                                   -> { publicKeyPem }
//   POST /internal/sign-csr        { csrPem, subject, serialHex? }              -> { serial, certPem, notBefore, notAfter, publicKeyPem }
//   POST /internal/generate-crl    { revoked:[{serial,revokedAt,reason}], crlNumber, days } -> { crlPem }
//   POST /internal/sign-blob       { dataB64 }                                  -> { signatureB64 } (DER ECDSA-SHA256, for the DLL blocklist)

import http from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, readFile, rm, chmod } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";

const run = promisify(execFile);
const PORT = Number(process.env.PORT || 8080);

// MemoriaCert=v1 extension. PLACEHOLDER OID: 1.3.6.1.4.1.99999 is not a registered Private Enterprise
// Number and MUST be replaced with a registered arc before production use (keep in sync with
// Memoria.Signing/MemoriaOids.cs).
const OID_ARC = "1.3.6.1.4.1.99999.1";
const OID_MEMORIA_CERT = `${OID_ARC}.1`;
const OID_NEXUS = `${OID_ARC}.2.1`;
const OID_GITHUB = `${OID_ARC}.2.2`;
const OID_DISCORD = `${OID_ARC}.2.3`;

const AUTHOR_VALID_DAYS = 9125; // ~25 years: long-lived by design (handoff section 2)

const REASONS = new Set([
  "unspecified", "keyCompromise", "CACompromise", "affiliationChanged",
  "superseded", "cessationOfOperation", "certificateHold",
]);

const NAME_RE = /^[\p{L}\p{N} ._'\-]{1,64}$/u;
const EMAIL_RE = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// ---- CA material (key written to a 0600 file in /tmp; never baked into the image) ----------------
let caDir;
async function ensureCa() {
  if (caDir) return caDir;
  const keyB64 = process.env.ISSUING_CA_KEY_B64;
  const certB64 = process.env.ISSUING_CA_CERT_B64;
  if (!keyB64 || !certB64) throw new HttpError(500, "Issuing CA material was not provided to the container.");
  const dir = await mkdtemp(path.join(tmpdir(), "ca-"));
  await writeFile(path.join(dir, "ca.key"), Buffer.from(keyB64, "base64"), { mode: 0o600 });
  await writeFile(path.join(dir, "ca.crt"), Buffer.from(certB64, "base64"));
  await chmod(path.join(dir, "ca.key"), 0o600);
  // Sanity: the key must match the certificate.
  const a = await openssl(["x509", "-in", path.join(dir, "ca.crt"), "-noout", "-pubkey"]);
  const b = await openssl(["pkey", "-in", path.join(dir, "ca.key"), "-pubout"]);
  if (a.stdout.trim() !== b.stdout.trim()) throw new HttpError(500, "Issuing CA key does not match the Issuing CA certificate.");
  caDir = dir;
  return dir;
}

// OpenSSL's -subj silently DROPS attributes given as raw numeric OIDs, so the platform-handle attribute types
// are registered under short names through an oid_section that every openssl invocation loads (OPENSSL_CONF).
const OID_CONF = path.join(tmpdir(), "memoria-oids.cnf");
const oidConfReady = writeFile(OID_CONF, [
  "openssl_conf = openssl_init",
  "[openssl_init]", "oid_section = memoria_oids",
  "[memoria_oids]",
  `memoriaNexusHandle = ${OID_NEXUS}`,
  `memoriaGitHubHandle = ${OID_GITHUB}`,
  `memoriaDiscordHandle = ${OID_DISCORD}`,
  "",
].join("\n"));

async function openssl(args, input) {
  await oidConfReady;
  try {
    const child = promisify(execFile)("openssl", args, { maxBuffer: 4 * 1024 * 1024, env: { ...process.env, OPENSSL_CONF: OID_CONF } });
    if (input !== undefined) child.child.stdin.end(input);
    return await child;
  } catch (e) {
    throw new HttpError(422, `openssl ${args[0]} failed: ${(e.stderr || e.message || "").toString().trim().slice(0, 300)}`);
  }
}

async function withTemp(fn) {
  const dir = await mkdtemp(path.join(tmpdir(), "job-"));
  try { return await fn(dir); } finally { await rm(dir, { recursive: true, force: true }); }
}

// ---- CSR handling -------------------------------------------------------------------------------
async function validateCsr(dir, csrPem) {
  if (typeof csrPem !== "string" || csrPem.length > 8192 || !/^-----BEGIN (NEW )?CERTIFICATE REQUEST-----/.test(csrPem.trim()))
    throw new HttpError(400, "csrPem must be a PEM certificate request.");
  const csrFile = path.join(dir, "req.csr");
  await writeFile(csrFile, csrPem);
  await openssl(["req", "-in", csrFile, "-noout", "-verify"]); // proof of possession (self-signature)
  const pub = await openssl(["req", "-in", csrFile, "-noout", "-pubkey"]);
  const pubFile = path.join(dir, "pub.pem");
  await writeFile(pubFile, pub.stdout);
  const text = (await openssl(["pkey", "-pubin", "-in", pubFile, "-noout", "-text"])).stdout;
  if (!/ASN1 OID: prime256v1/.test(text)) throw new HttpError(422, "Public key must be ECDSA P-256 (prime256v1).");
  return { csrFile, pubFile, publicKeyPem: pub.stdout };
}

function checkName(label, v, required) {
  if (v === undefined || v === null || v === "") {
    if (required) throw new HttpError(400, `${label} is required.`);
    return undefined;
  }
  if (typeof v !== "string" || !NAME_RE.test(v)) throw new HttpError(400, `${label} contains unsupported characters or is too long.`);
  return v;
}

function buildSubject(s) {
  if (!s || typeof s !== "object") throw new HttpError(400, "subject is required.");
  const parts = [["CN", checkName("subject.cn", s.cn, true)]];
  const org = checkName("subject.org", s.org, false);
  if (org) parts.push(["O", org]);
  if (s.email) {
    if (typeof s.email !== "string" || !EMAIL_RE.test(s.email)) throw new HttpError(400, "subject.email is invalid.");
    parts.push(["emailAddress", s.email]);
  }
  // Short names are defined in OID_CONF (see openssl()); they map to the placeholder OIDs above.
  for (const [key, name] of [["nexus", "memoriaNexusHandle"], ["github", "memoriaGitHubHandle"], ["discord", "memoriaDiscordHandle"]]) {
    const v = checkName(`subject.${key}`, s[key], false);
    if (v) parts.push([name, v]);
  }
  // Every value was restricted to a charset that cannot contain '/', '=' or '\', so no subject injection.
  return parts.map(([k, v]) => `/${k}=${v}`).join("");
}

async function signCsr(body) {
  const caPath = await ensureCa();
  const subj = buildSubject(body.subject);
  return withTemp(async (dir) => {
    const { pubFile, publicKeyPem } = await validateCsr(dir, body.csrPem);

    // Author certificate: CA:false, code signing, MemoriaCert=v1 (handoff sections 2-3).
    const ext = [
      "basicConstraints = critical, CA:FALSE",
      "keyUsage = critical, digitalSignature",
      "extendedKeyUsage = codeSigning",
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid",
      `${OID_MEMORIA_CERT} = ASN1:UTF8String:MemoriaCert=v1`,
      "",
    ].join("\n");
    const extFile = path.join(dir, "author.ext");
    await writeFile(extFile, ext);

    const serialBytes = randomBytes(16);
    serialBytes[0] &= 0x7f; // positive INTEGER
    if (serialBytes[0] === 0) serialBytes[0] = 1;
    const serial = serialBytes.toString("hex").toUpperCase();

    const certFile = path.join(dir, "author.pem");
    await openssl([
      "x509", "-new", "-subj", subj, "-force_pubkey", pubFile,
      "-CA", path.join(caPath, "ca.crt"), "-CAkey", path.join(caPath, "ca.key"),
      "-set_serial", `0x${serial}`, "-days", String(AUTHOR_VALID_DAYS), "-sha256",
      "-extfile", extFile, "-out", certFile,
    ]);
    // Independent check that the result chains to the Issuing CA.
    await openssl(["verify", "-partial_chain", "-purpose", "any", "-CAfile", path.join(caPath, "ca.crt"), certFile]);

    const dates = (await openssl(["x509", "-in", certFile, "-noout", "-dateopt", "iso_8601", "-startdate", "-enddate"])).stdout;
    const nb = /notBefore=(.+)/.exec(dates)?.[1]?.trim();
    const na = /notAfter=(.+)/.exec(dates)?.[1]?.trim();
    return {
      serial,
      certPem: await readFile(certFile, "utf8"),
      notBefore: new Date(nb.replace(" ", "T")).toISOString(),
      notAfter: new Date(na.replace(" ", "T")).toISOString(),
      publicKeyPem,
    };
  });
}

// ---- CRL ----------------------------------------------------------------------------------------
const opensslDate = (d) => d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"; // YYMMDDHHMMSSZ

async function generateCrl(body) {
  const caPath = await ensureCa();
  const revoked = Array.isArray(body.revoked) ? body.revoked : [];
  const crlNumber = Number(body.crlNumber);
  const days = Number(body.days);
  if (!Number.isInteger(crlNumber) || crlNumber < 1) throw new HttpError(400, "crlNumber must be a positive integer.");
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new HttpError(400, "days must be 1..3650.");

  return withTemp(async (dir) => {
    const lines = revoked.map((r) => {
      if (!/^[0-9A-Fa-f]{2,40}$/.test(r.serial) || r.serial.length % 2) throw new HttpError(400, "Bad serial.");
      const reason = REASONS.has(r.reason) ? r.reason : "unspecified";
      const at = new Date(r.revokedAt);
      if (Number.isNaN(at.getTime())) throw new HttpError(400, "Bad revokedAt.");
      const rev = reason === "unspecified" ? opensslDate(at) : `${opensslDate(at)},${reason}`;
      return `R\t491231235959Z\t${rev}\t${r.serial.toUpperCase()}\tunknown\t/CN=revoked`;
    });
    await writeFile(path.join(dir, "index.txt"), lines.length ? lines.join("\n") + "\n" : "");
    await writeFile(path.join(dir, "index.txt.attr"), "unique_subject = no\n");
    await writeFile(path.join(dir, "crlnumber"), crlNumber.toString(16).toUpperCase().padStart(2, "0") + "\n");
    const cnf = [
      "[ ca ]", "default_ca = CA_default",
      "[ CA_default ]",
      `database = ${dir}/index.txt`,
      `crlnumber = ${dir}/crlnumber`,
      `certificate = ${caPath}/ca.crt`,
      `private_key = ${caPath}/ca.key`,
      "default_md = sha256",
      `default_crl_days = ${days}`,
      "crl_extensions = crl_ext",
      "[ crl_ext ]", "authorityKeyIdentifier = keyid:always", "",
    ].join("\n");
    const cnfFile = path.join(dir, "ca.cnf");
    await writeFile(cnfFile, cnf);
    const out = path.join(dir, "out.crl");
    await openssl(["ca", "-batch", "-config", cnfFile, "-gencrl", "-out", out]);
    return { crlPem: await readFile(out, "utf8") };
  });
}

// ---- blob signing (DLL blocklist) ---------------------------------------------------------------
async function signBlob(body) {
  const caPath = await ensureCa();
  if (typeof body.dataB64 !== "string" || body.dataB64.length > 4 * 1024 * 1024) throw new HttpError(400, "dataB64 required.");
  return withTemp(async (dir) => {
    const data = path.join(dir, "data.bin");
    const sig = path.join(dir, "sig.der");
    await writeFile(data, Buffer.from(body.dataB64, "base64"));
    await openssl(["dgst", "-sha256", "-sign", path.join(caPath, "ca.key"), "-out", sig, data]);
    return { signatureB64: (await readFile(sig)).toString("base64") };
  });
}

// ---- HTTP plumbing ------------------------------------------------------------------------------
async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 5 * 1024 * 1024) throw new HttpError(413, "Body too large.");
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); }
  catch { throw new HttpError(400, "Invalid JSON."); }
}

const routes = {
  "POST /internal/validate-csr": async (b) => withTemp(async (dir) => ({ publicKeyPem: (await validateCsr(dir, b.csrPem)).publicKeyPem })),
  "POST /internal/sign-csr": signCsr,
  "POST /internal/generate-crl": generateCrl,
  "POST /internal/sign-blob": signBlob,
};

http.createServer(async (req, res) => {
  const send = (status, obj) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(obj));
  };
  try {
    const key = `${req.method} ${new URL(req.url, "http://x").pathname}`;
    if (key === "GET /health") return send(200, { ok: true });
    const handler = routes[key];
    if (!handler) return send(404, { error: "not found" });
    send(200, await handler(await readJson(req)));
  } catch (e) {
    if (e instanceof HttpError) return send(e.status, { error: e.message });
    console.error(e);
    send(500, { error: "internal error" });
  }
}).listen(PORT, "0.0.0.0", () => console.log(`signing service listening on ${PORT}`));
