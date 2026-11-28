// Unit tests for the signing Worker's sealed staff-CA key store and Durable Object request rewriting (signing-worker/src/keystore.ts, ops.ts).
// Run: npm run test:signing-worker. No cloudflare:workers import is needed: both modules run on plain node (WebCrypto).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { load } from "./test-helpers.mjs";

const ks = await load("signing-worker/src/keystore.ts", "sw-keystore.mjs");
const ops = await load("signing-worker/src/ops.ts", "sw-ops.mjs");

const kek = () => randomBytes(32).toString("base64");
const KEY_PEM = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPLACEHOLDERPLACEHOLDERPLACEHOLDERPLACEHOLDER\n-----END EC PRIVATE KEY-----\n";
const CERT_PEM = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n";
const memStorage = () => {
  const m = new Map();
  return { m, get: async (k) => m.get(k), put: async (k, v) => { m.set(k, structuredClone(v)); } };
};
const SERIAL = "12E528D131D49CC6C1D4463020CC36DA";

test("seal/open roundtrip returns the exact PEM", async () => {
  const k = kek();
  const sealed = await ks.sealKey(k, SERIAL, KEY_PEM);
  assert.equal(sealed.v, 1);
  assert.equal(await ks.openKey(k, SERIAL, sealed), KEY_PEM);
});
test("a wrong KEK cannot open a sealed key", async () => {
  const sealed = await ks.sealKey(kek(), SERIAL, KEY_PEM);
  await assert.rejects(ks.openKey(kek(), SERIAL, sealed));
});
test("a flipped ciphertext bit fails authentication", async () => {
  const k = kek();
  const sealed = await ks.sealKey(k, SERIAL, KEY_PEM);
  const ct = Buffer.from(sealed.ct, "base64");
  ct[3] ^= 1;
  await assert.rejects(ks.openKey(k, SERIAL, { ...sealed, ct: ct.toString("base64") }));
});
test("a record moved to another serial fails (AAD binds the serial)", async () => {
  const k = kek();
  const sealed = await ks.sealKey(k, SERIAL, KEY_PEM);
  await assert.rejects(ks.openKey(k, "AB".repeat(16), sealed));
});
test("every seal uses a fresh IV and the stored record contains no PEM text", async () => {
  const k = kek();
  const a = await ks.sealKey(k, SERIAL, KEY_PEM);
  const b = await ks.sealKey(k, SERIAL, KEY_PEM);
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ct, b.ct);
  assert.doesNotMatch(JSON.stringify(a), /BEGIN|PRIVATE|MHcC/);
});
test("the KEK must be exactly 32 bytes of base64", async () => {
  await assert.rejects(ks.sealKey(undefined, SERIAL, KEY_PEM), /not configured/);
  await assert.rejects(ks.sealKey(randomBytes(16).toString("base64"), SERIAL, KEY_PEM), /32 bytes/);
  await assert.rejects(ks.sealKey(randomBytes(33).toString("base64"), SERIAL, KEY_PEM), /32 bytes/);
});

test("prepare rejects caller-supplied CA material (ca / keyPem / caKeyPem, also nested)", async () => {
  const env = { STAFF_CA_KEK_B64: kek() };
  for (const evil of [{ ca: {} }, { keyPem: "x" }, { caKeyPem: "x" }, { subject: { keyPem: "x" } }]) {
    for (const op of ["/internal/sign-csr", "/internal/generate-crl", "/internal/create-staff-ca", "/internal/sign-blob", "/internal/validate-csr"]) {
      await assert.rejects(ops.prepare(op, { staffCaSerial: SERIAL, issuer: "staff", ...evil }, memStorage(), env), (e) => e.status === 400, JSON.stringify(evil));
    }
  }
});

test("create-staff-ca: finish seals the key into storage and strips keyPem from the response", async () => {
  const env = { STAFF_CA_KEK_B64: kek() };
  const st = memStorage();
  const out = await ops.finish("/internal/create-staff-ca", { serial: SERIAL, certPem: CERT_PEM, keyPem: KEY_PEM, notBefore: "a", notAfter: "b", publicKeyPem: "P" }, st, env);
  assert.equal(out.keyPem, undefined);
  assert.equal(out.serial, SERIAL);
  assert.equal(out.certPem, CERT_PEM);
  const stored = st.m.get(`staffca:${SERIAL}`);
  assert.ok(stored, "a record was stored");
  assert.doesNotMatch(JSON.stringify(stored), /BEGIN|PRIVATE|MHcC/);
  assert.equal(st.m.get(`staffcacert:${SERIAL}`), CERT_PEM);
});

test("sign-csr and generate-crl(staff) get the decrypted key injected; the issuing CRL and other ops do not", async () => {
  const env = { STAFF_CA_KEK_B64: kek() };
  const st = memStorage();
  await ops.finish("/internal/create-staff-ca", { serial: SERIAL, certPem: CERT_PEM, keyPem: KEY_PEM }, st, env);
  const sign = await ops.prepare("/internal/sign-csr", { csrPem: "x", staffCaSerial: SERIAL.toLowerCase() }, st, env);
  assert.deepEqual(sign.ca, { keyPem: KEY_PEM, certPem: CERT_PEM });
  const crl = await ops.prepare("/internal/generate-crl", { issuer: "staff", staffCaSerial: SERIAL, revoked: [], crlNumber: 1, days: 30 }, st, env);
  assert.equal(crl.ca.keyPem, KEY_PEM);
  const issuing = await ops.prepare("/internal/generate-crl", { issuer: "issuing", revoked: [], crlNumber: 1, days: 30 }, st, env);
  assert.equal(issuing.ca, undefined);
  const blob = await ops.prepare("/internal/sign-blob", { dataB64: "AAAA" }, st, env);
  assert.equal(blob.ca, undefined);
});

test("a missing record (or one sealed under another KEK) gives a 409 'staff CA key unavailable'", async () => {
  const st = memStorage();
  await assert.rejects(ops.prepare("/internal/sign-csr", { csrPem: "x", staffCaSerial: SERIAL }, st, { STAFF_CA_KEK_B64: kek() }), (e) => e.status === 409 && /unavailable/.test(e.message));
  await ops.finish("/internal/create-staff-ca", { serial: SERIAL, certPem: CERT_PEM, keyPem: KEY_PEM }, st, { STAFF_CA_KEK_B64: kek() });
  await assert.rejects(ops.prepare("/internal/sign-csr", { csrPem: "x", staffCaSerial: SERIAL }, st, { STAFF_CA_KEK_B64: kek() }), (e) => e.status === 409);
});

test("staffCaSerial must be a hex serial", async () => {
  const env = { STAFF_CA_KEK_B64: kek() };
  for (const bad of [undefined, "", "xyz", "../etc", "1"]) {
    await assert.rejects(ops.prepare("/internal/sign-csr", { csrPem: "x", staffCaSerial: bad }, memStorage(), env), (e) => e.status === 400, String(bad));
  }
});
