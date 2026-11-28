// Memoria signing service (runs inside the Cloudflare Container).
//
// INTERNAL ONLY. The Worker never exposes these routes; it forwards only the exact paths below
// through the SigningContainer Durable Object. This process holds the Issuing CA private key (from its start env).
// Staff CA private keys are NOT held here: the Durable Object seals them (AES-GCM) in its own storage and injects the
// one needed key as `ca:{keyPem,certPem}` for a single request. It is written to a 0600 temp dir and deleted in `finally`.
// All cryptography is done by the OpenSSL binary installed in the image; this file only validates
// input and orchestrates `openssl` invocations. ECDSA P-256 / SHA-256 everywhere.
//
// 4-tier PKI: Root (offline) -> Issuing CA (this process) -> per-staff CA -> Author -> signed DLL.
//
// Routes:
//   GET  /health
//   POST /internal/validate-csr     { csrPem }                                                    -> { publicKeyPem }
//   POST /internal/create-staff-ca  { githubId, login }                                           -> { serial, certPem, notBefore, notAfter, publicKeyPem, keyPem }
//   POST /internal/sign-csr         { csrPem, subject, staffCaSerial, ca:{keyPem,certPem} }       -> { serial, certPem, notBefore, notAfter, publicKeyPem }
//   POST /internal/generate-crl     { issuer:"issuing"|"staff", ca?:{keyPem,certPem}, revoked:[{serial,revokedAt,reason}], crlNumber, days } -> { crlPem }
//   POST /internal/sign-blob        { dataB64 }                                                   -> { signatureB64 } (DER ECDSA-SHA256, for the DLL blocklist)

import http from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, readFile, rm, chmod } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";

const run = promisify(execFile);
const PORT = Number(process.env.PORT || 8080);

// Base URL baked into AIA / CDP extensions of every issued certificate. Permanent hostname, plain http is the norm.
const PKI_BASE_URL = (process.env.PKI_BASE_URL || "").replace(/\/+$/, "");
if (!/^https?:\/\/[A-Za-z0-9.\-]+(:[0-9]{1,5})?$/.test(PKI_BASE_URL)) {
  console.error("PKI_BASE_URL must be an http(s) origin without a path, e.g. http://pki.memoria.modcdn.win");
  process.exit(1);
}

// MemoriaCert=v1 extension. PLACEHOLDER OID: 1.3.6.1.4.1.99999 is not a registered Private Enterprise
// Number and MUST be replaced with a registered arc before production use (keep in sync with
// Memoria.Signing/MemoriaOids.cs).
const OID_ARC = "1.3.6.1.4.1.99999.1";
const OID_MEMORIA_CERT = `${OID_ARC}.1`;
const OID_NEXUS = `${OID_ARC}.2.1`;
const OID_GITHUB = `${OID_ARC}.2.2`;
const OID_DISCORD = `${OID_ARC}.2.3`;
const OID_HANDLE = `${OID_ARC}.2.4`;          // Memoria handle (author subject), machine-readable copy of the CN handle
const OID_STAFF_GITHUB_ID = `${OID_ARC}.2.5`; // numeric GitHub id of the staffer (staff CA subject): the identity; the login is display-only

const AUTHOR_VALID_DAYS = 9125;     // ~25 years: long-lived by design (handoff section 2)
const STAFF_CA_VALID_DAYS = 10950;  // ~30 years
const MAX_HANDLE = 30;              // "Memoria Developer Certificate for " (34 chars) + handle must fit the 64-char X.509 CN limit

const REASONS = new Set([
  "unspecified", "keyCompromise", "CACompromise", "affiliationChanged",
  "superseded", "cessationOfOperation", "certificateHold",
]);

const NAME_RE = /^[\p{L}\p{N} ._'\-]{1,64}$/u;
const EMAIL_RE = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$/;
const LOGIN_RE = /^[A-Za-z0-9-]{1,39}$/;
const GITHUB_ID_RE = /^[0-9]{1,12}$/;
const SERIAL_RE = /^[0-9A-F]{2,40}$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// ---- OpenSSL plumbing ---------------------------------------------------------------------------
// OpenSSL's -subj silently DROPS attributes given as raw numeric OIDs, so the private attribute types
// are registered under short names through an oid_section that every openssl invocation loads (OPENSSL_CONF).
const OID_CONF = path.join(tmpdir(), "memoria-oids.cnf");
const oidConfReady = writeFile(OID_CONF, [
  "openssl_conf = openssl_init",
  "[openssl_init]", "oid_section = memoria_oids",
  "[memoria_oids]",
  `memoriaNexusHandle = ${OID_NEXUS}`,
  `memoriaGitHubHandle = ${OID_GITHUB}`,
  `memoriaDiscordHandle = ${OID_DISCORD}`,
  `memoriaHandle = ${OID_HANDLE}`,
  `memoriaStaffGitHubId = ${OID_STAFF_GITHUB_ID}`,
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

// ---- CA material ---------------------------------------------------------------------------------
/** Writes ca.key (0600) + ca.crt into `dir` and checks that the key matches the certificate. */
async function writeCa(dir, keyPem, certPem) {
  if (typeof keyPem !== "string" || typeof certPem !== "string" || keyPem.length > 8192 || certPem.length > 8192
    || !/^-----BEGIN (EC )?PRIVATE KEY-----/.test(keyPem.trim()) || !/^-----BEGIN CERTIFICATE-----/.test(certPem.trim()))
    throw new HttpError(400, "ca.keyPem and ca.certPem must be PEM.");
  await writeFile(path.join(dir, "ca.key"), keyPem, { mode: 0o600 });
  await writeFile(path.join(dir, "ca.crt"), certPem);
  await chmod(path.join(dir, "ca.key"), 0o600);
  const a = await openssl(["x509", "-in", path.join(dir, "ca.crt"), "-noout", "-pubkey"]);
  const b = await openssl(["pkey", "-in", path.join(dir, "ca.key"), "-pubout"]);
  if (a.stdout.trim() !== b.stdout.trim()) throw new HttpError(500, "CA key does not match the CA certificate.");
  return dir;
}

// The Issuing CA key arrives in the container start env and lives in one 0600 temp dir for the life of the process.
let issuingDir;
async function ensureIssuing() {
  if (issuingDir) return issuingDir;
  const keyB64 = process.env.ISSUING_CA_KEY_B64;
  const certB64 = process.env.ISSUING_CA_CERT_B64;
  if (!keyB64 || !certB64) throw new HttpError(500, "Issuing CA material was not provided to the container.");
  const dir = await mkdtemp(path.join(tmpdir(), "ca-"));
  await writeCa(dir, Buffer.from(keyB64, "base64").toString("utf8"), Buffer.from(certB64, "base64").toString("utf8"));
  issuingDir = dir;
  return dir;
}

/** Per-request staff CA material (injected by the Durable Object): a temp dir that is always removed afterwards. */
async function withStaffCa(material, fn) {
  if (!material || typeof material !== "object") throw new HttpError(400, "ca material is required.");
  return withTemp(async (dir) => fn(await writeCa(dir, material.keyPem, material.certPem)));
}

/** Whole days between now and the certificate's notAfter, minus one day of safety. */
async function daysUntilExpiry(certFile) {
  const out = (await openssl(["x509", "-in", certFile, "-noout", "-dateopt", "iso_8601", "-enddate"])).stdout;
  const na = /notAfter=(.+)/.exec(out)?.[1]?.trim();
  const ms = new Date(na.replace(" ", "T")).getTime() - Date.now();
  return Math.floor(ms / 86400000) - 1;
}
const cappedDays = async (requested, issuerCertFile) => {
  const left = await daysUntilExpiry(issuerCertFile);
  if (left < 1) throw new HttpError(409, "The issuing certificate is about to expire.");
  return Math.min(requested, left);
};

async function certDates(certFile) {
  const dates = (await openssl(["x509", "-in", certFile, "-noout", "-dateopt", "iso_8601", "-startdate", "-enddate"])).stdout;
  const nb = /notBefore=(.+)/.exec(dates)?.[1]?.trim();
  const na = /notAfter=(.+)/.exec(dates)?.[1]?.trim();
  return { notBefore: new Date(nb.replace(" ", "T")).toISOString(), notAfter: new Date(na.replace(" ", "T")).toISOString() };
}

function newSerial() {
  const serialBytes = randomBytes(16);
  serialBytes[0] &= 0x7f; // positive INTEGER
  if (serialBytes[0] === 0) serialBytes[0] = 1;
  return serialBytes.toString("hex").toUpperCase();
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

/** Author subject: CN = "Memoria Developer Certificate for <handle>" + the handle in its own private-arc attribute. */
function buildAuthorSubject(s) {
  if (!s || typeof s !== "object") throw new HttpError(400, "subject is required.");
  const handle = checkName("subject.handle", s.handle, true);
  if ([...handle].length > MAX_HANDLE) throw new HttpError(400, `subject.handle must be at most ${MAX_HANDLE} characters.`);
  const cn = `Memoria Developer Certificate for ${handle}`;
  if ([...cn].length > 64) throw new HttpError(400, "Certificate common name is too long.");
  const parts = [["CN", cn]];
  const org = checkName("subject.org", s.org, false);
  if (org) parts.push(["O", org]);
  // The email is put in the certificate ONLY when the API Worker sends it (developer opted in).
  if (s.email) {
    if (typeof s.email !== "string" || !EMAIL_RE.test(s.email)) throw new HttpError(400, "subject.email is invalid.");
    parts.push(["emailAddress", s.email]);
  }
  parts.push(["memoriaHandle", handle]);
  // Short names are defined in OID_CONF (see above); they map to the placeholder OIDs.
  for (const [key, name] of [["nexus", "memoriaNexusHandle"], ["github", "memoriaGitHubHandle"], ["discord", "memoriaDiscordHandle"]]) {
    const v = checkName(`subject.${key}`, s[key], false);
    if (v) parts.push([name, v]);
  }
  // Every value was restricted to a charset that cannot contain '/', '=' or '\', so no subject injection.
  return parts.map(([k, v]) => `/${k}=${v}`).join("");
}

/** Staff CA subject: CN = "Memoria Staff CA for <login>" + the numeric GitHub id (the identity) in a signed private attribute. */
function buildStaffCaSubject(githubId, login) {
  if (typeof login !== "string" || !LOGIN_RE.test(login)) throw new HttpError(400, "login must be a GitHub login.");
  if (typeof githubId !== "string" || !GITHUB_ID_RE.test(githubId)) throw new HttpError(400, "githubId must be a numeric GitHub user id.");
  return `/CN=Memoria Staff CA for ${login}/O=Memoria/memoriaStaffGitHubId=${githubId}`;
}

const aiaCdp = (issuerCertUrl, crlUrl) => [
  `authorityInfoAccess = caIssuers;URI:${issuerCertUrl}`,
  `crlDistributionPoints = URI:${crlUrl}`,
];

// ---- Staff CA creation (signed by the Issuing CA) ---------------------------------------------
async function createStaffCa(body) {
  const subj = buildStaffCaSubject(body.githubId, body.login);
  const issuing = await ensureIssuing();
  return withTemp(async (dir) => {
    const keyFile = path.join(dir, "staff.key");
    await openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", keyFile]);
    await chmod(keyFile, 0o600);
    const pubFile = path.join(dir, "staff.pub");
    await writeFile(pubFile, (await openssl(["pkey", "-in", keyFile, "-pubout"])).stdout);
    const ext = [
      "basicConstraints = critical, CA:TRUE, pathlen:0",
      "keyUsage = critical, keyCertSign, cRLSign",
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid",
      ...aiaCdp(`${PKI_BASE_URL}/pki/issuing1.crt`, `${PKI_BASE_URL}/crl/issuing.crl`),
      "",
    ].join("\n");
    const extFile = path.join(dir, "staff.ext");
    await writeFile(extFile, ext);
    const serial = newSerial();
    const certFile = path.join(dir, "staff.pem");
    await openssl([
      "x509", "-new", "-subj", subj, "-force_pubkey", pubFile,
      "-CA", path.join(issuing, "ca.crt"), "-CAkey", path.join(issuing, "ca.key"),
      "-set_serial", `0x${serial}`, "-days", String(await cappedDays(STAFF_CA_VALID_DAYS, path.join(issuing, "ca.crt"))), "-sha256",
      "-extfile", extFile, "-out", certFile,
    ]);
    // The staff CA must verify under the Issuing CA with pathLen intact (the Issuing CA is pathLen:1).
    await openssl(["verify", "-partial_chain", "-purpose", "any", "-CAfile", path.join(issuing, "ca.crt"), certFile]);
    return {
      serial,
      certPem: await readFile(certFile, "utf8"),
      ...(await certDates(certFile)),
      publicKeyPem: await readFile(pubFile, "utf8"),
      // The Durable Object seals this and strips it before anything reaches the API Worker.
      keyPem: await readFile(keyFile, "utf8"),
    };
  });
}

// ---- Author signing (signed by the APPROVING staffer's CA) --------------------------------------
async function signCsr(body) {
  const subj = buildAuthorSubject(body.subject);
  const staffSerial = typeof body.staffCaSerial === "string" ? body.staffCaSerial.toUpperCase() : "";
  if (!SERIAL_RE.test(staffSerial) || staffSerial.length % 2) throw new HttpError(400, "staffCaSerial is required.");
  return withStaffCa(body.ca, (caPath) => withTemp(async (dir) => {
    const { pubFile, publicKeyPem } = await validateCsr(dir, body.csrPem);

    // Author certificate: CA:false, code signing, MemoriaCert=v1, AIA -> staff CA cert, CDP -> that staff CA's CRL.
    const ext = [
      "basicConstraints = critical, CA:FALSE",
      "keyUsage = critical, digitalSignature",
      "extendedKeyUsage = codeSigning",
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid",
      ...aiaCdp(`${PKI_BASE_URL}/pki/staff/${staffSerial}.crt`, `${PKI_BASE_URL}/crl/staff/${staffSerial}.crl`),
      `${OID_MEMORIA_CERT} = ASN1:UTF8String:MemoriaCert=v1`,
      "",
    ].join("\n");
    const extFile = path.join(dir, "author.ext");
    await writeFile(extFile, ext);

    const serial = newSerial();
    const certFile = path.join(dir, "author.pem");
    await openssl([
      "x509", "-new", "-subj", subj, "-force_pubkey", pubFile,
      "-CA", path.join(caPath, "ca.crt"), "-CAkey", path.join(caPath, "ca.key"),
      "-set_serial", `0x${serial}`, "-days", String(await cappedDays(AUTHOR_VALID_DAYS, path.join(caPath, "ca.crt"))), "-sha256",
      "-extfile", extFile, "-out", certFile,
    ]);
    // Independent check that the result chains to the staff CA and is an end-entity certificate.
    await openssl(["verify", "-partial_chain", "-purpose", "any", "-CAfile", path.join(caPath, "ca.crt"), certFile]);
    const text = (await openssl(["x509", "-in", certFile, "-noout", "-text"])).stdout;
    if (!/CA:FALSE/.test(text)) throw new HttpError(500, "Issued author certificate is not CA:FALSE.");

    return { serial, certPem: await readFile(certFile, "utf8"), ...(await certDates(certFile)), publicKeyPem };
  }));
}

// ---- CRL ----------------------------------------------------------------------------------------
const opensslDate = (d) => d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"; // YYMMDDHHMMSSZ

async function generateCrl(body) {
  const revoked = Array.isArray(body.revoked) ? body.revoked : [];
  const crlNumber = Number(body.crlNumber);
  const days = Number(body.days);
  if (body.issuer !== "issuing" && body.issuer !== "staff") throw new HttpError(400, "issuer must be 'issuing' or 'staff'.");
  if (!Number.isInteger(crlNumber) || crlNumber < 1) throw new HttpError(400, "crlNumber must be a positive integer.");
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new HttpError(400, "days must be 1..3650.");

  const build = (caPath) => withTemp(async (dir) => {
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
  return body.issuer === "issuing" ? build(await ensureIssuing()) : withStaffCa(body.ca, build);
}

// ---- blob signing (DLL blocklist) ---------------------------------------------------------------
async function signBlob(body) {
  const caPath = await ensureIssuing();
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
  "POST /internal/create-staff-ca": createStaffCa,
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
