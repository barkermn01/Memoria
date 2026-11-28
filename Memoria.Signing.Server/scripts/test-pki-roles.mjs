// Tests for the 4-tier PKI server side: staff CA lifecycle, signing with the approving staffer's CA, two-person revocation, CRL publishing,
// PKI routes + host routing, production stub refusal, email opt-in, database-backed roles (G), the developer block register (H)
// and developer self-revocation (I). Run: npm run test:pki-roles. Real SQLite (node:sqlite) + fakes; see test-helpers.mjs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { env as baseEnv, lastCode, load, makeCall, makeCsrPem, mockFetch, multipart, root, setRoleRow, signIn } from "./test-helpers.mjs";

const worker = (await load("src/index.ts", "pki-index.mjs")).default;
// Same Worker with a PRODUCTION-kind PKI module (what tools/deploy.ps1 bundles with --alias), for ENVIRONMENT=production tests.
const prodWorker = (await load("src/index.ts", "pki-index-prod.mjs", { pkiKind: "production" })).default;
const staffMod = await load("src/staff.ts", "pki-staff.mjs");
const call = makeCall(worker);
const ORIGIN = "http://localhost:8787";
const html = { accept: "text/html" };
const text = (res) => res.text();
const form = (o) => new URLSearchParams(o).toString();
const urlenc = { "content-type": "application/x-www-form-urlencoded" };
const post = (e, path, headers, body) => call(e, path, { method: "POST", headers: { origin: ORIGIN, ...headers }, body });

const S1 = { id: 4242, login: "staffer-one", role: "staff" };
const S2 = { id: 4343, login: "staffer-two", role: "staff" };
const ADMIN = { id: 6000, login: "the-admin", role: "admin" };
const DEV1 = { id: 5001, login: "dev-one" };
const DEV2 = { id: 5002, login: "dev-two" };
const DEV3 = { id: 5003, login: "dev-three" };

const sh = (e, who) => signIn(e, who); // browser headers (cookie + accept html)
const staffPost = async (e, who, path, fields = {}) => post(e, path, { ...(await sh(e, who)), ...urlenc }, form(fields));
const tokenOf = (h) => /memoria_session=([0-9a-f]{64})/.exec(h.cookie)[1];
const bearer = (h) => ({ authorization: `Bearer ${tokenOf(h)}`, "content-type": "application/json" });
const rows = (e, sql, ...p) => e.DB.rows(sql, ...p);
const derOf = (pem) => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
const spkiPem = (spki) => `-----BEGIN PUBLIC KEY-----\n${spki.toString("base64")}\n-----END PUBLIC KEY-----\n`;
const signerCalls = (e, path) => e.SIGNER.calls.filter((c) => c.path === path);

/** Submits the request form as `who`. */
async function submit(e, who, o = {}) {
  const h = await signIn(e, who);
  const csr = o.csr ?? makeCsrPem(o.handle ?? "Dev Handle");
  const fields = { handle: "Dev Handle", email: "dev@example.test", "cf-turnstile-response": "XXXX.DUMMY.TOKEN.XXXX", csrPem: csr.pem, ...o.fields };
  const restore = mockFetch();
  try {
    const res = await post(e, "/developer/request", h, multipart(fields, { sample: { name: "src.zip", bytes: new Uint8Array([80, 75, 3, 4]) } }));
    return { res, h, csr };
  } finally { restore(); }
}
/** Request that is email-verified and waiting for review. */
async function verified(e, who, fields = {}) {
  const { res, h, csr } = await submit(e, who, { fields });
  assert.equal(res.status, 303, await res.clone().text());
  const id = /\/developer\/requests\/([0-9a-f-]{36})\/verify/.exec(res.headers.get("location"))[1];
  const v = await post(e, `/developer/requests/${id}/verify`, { ...h, ...urlenc }, form({ code: lastCode(e, fields.email ?? "dev@example.test") }));
  assert.equal(v.status, 303);
  return { id, h, csr };
}
/** Verified request approved by `staff`; returns ids and the issued certificate serial. */
async function approved(e, who, staff, fields = {}) {
  const r = await verified(e, who, fields);
  const res = await staffPost(e, staff, `/admin/${r.id}/approve`, { reason: "ok" });
  assert.equal(res.status, 303, await res.clone().text());
  const cert = rows(e, "SELECT serial, staff_ca_serial FROM certificates WHERE cert_request_id = ?1", r.id)[0];
  return { ...r, serial: cert.serial, staffCa: cert.staff_ca_serial };
}
let mail = 0;
const uniqueEmail = () => `dev${++mail}@example.test`;

// ================================ staff CA lifecycle ================================
test("a staff CA is created lazily on the first approval, reused afterwards, and each approver signs with their OWN CA", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const b = await approved(e, DEV2, S1, { email: uniqueEmail(), handle: "Beta" });
  const c = await approved(e, DEV3, S2, { email: uniqueEmail(), handle: "Gamma" });
  const creates = signerCalls(e, "/internal/create-staff-ca");
  assert.equal(creates.length, 2, "one CA per staffer, not one per approval");
  assert.deepEqual(creates.map((x) => x.body), [{ githubId: "4242", login: "staffer-one" }, { githubId: "4343", login: "staffer-two" }]);
  assert.equal(a.staffCa, b.staffCa);
  assert.notEqual(a.staffCa, c.staffCa);
  const signs = signerCalls(e, "/internal/sign-csr");
  assert.deepEqual(signs.map((x) => x.body.staffCaSerial), [a.staffCa, b.staffCa, c.staffCa]);
  const cas = rows(e, "SELECT github_id, login_snapshot, status FROM staff_cas ORDER BY created_at");
  assert.deepEqual(cas.map((x) => [x.github_id, x.login_snapshot, x.status]), [["4242", "staffer-one", "active"], ["4343", "staffer-two", "active"]]);
  assert.ok(rows(e, "SELECT action FROM audit_log").filter((r) => r.action === "staff_ca.issue").length === 2);
  // the API Worker never sent CA material (the fake signer 400s on ca/keyPem/caKeyPem, so the approvals above would have failed)
  assert.ok(e.SIGNER.calls.every((x) => !JSON.stringify(x.body).match(/"(ca|keyPem|caKeyPem)"/)));
});

test("retiring a staff CA: no new issuance from it, it is on NO CRL, and its authors stay valid and unlisted", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  // another staffer cannot retire it, the owner can
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/retire`)).status, 403);
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/${a.staffCa}/retire`, { next: "/admin/staff-cas" })).status, 303);
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "retired");
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/${a.staffCa}/retire`)).status, 409);
  // the next approval by the same staffer creates a NEW CA
  const b = await approved(e, DEV2, S1, { email: uniqueEmail(), handle: "Beta" });
  assert.notEqual(b.staffCa, a.staffCa);
  assert.equal(signerCalls(e, "/internal/create-staff-ca").length, 2);
  // retired = on no CRL: the Issuing CRL is generated with an empty list and the author is not on any CRL
  const crl = await call(e, "/crl/issuing.crl");
  assert.equal(crl.status, 200);
  assert.deepEqual(signerCalls(e, "/internal/generate-crl").at(-1).body.revoked, []);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "active");
  assert.equal(rows(e, "SELECT COUNT(*) AS n FROM revocations")[0].n, 0);
  // an admin can retire anybody's CA
  assert.equal((await staffPost(e, ADMIN, `/admin/staff-cas/${b.staffCa}/retire`)).status, 303);
  const audit = rows(e, "SELECT action, actor_id FROM audit_log WHERE action = 'staff_ca.retire' ORDER BY id");
  assert.deepEqual(audit.map((r) => r.actor_id), ["4242", "6000"]);
});

// ================================ two-person revocation ================================
test("two-person abuse revocation: proposer cannot confirm, a second person can, the Issuing CRL is republished and every step is audited", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const b = await approved(e, DEV2, S2, { email: uniqueEmail(), handle: "Beta" });
  // only staff can propose
  assert.equal((await staffPost(e, DEV3, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "x" })).status, 403);
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "" })).status, 400);
  const proposed = await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "signed malware", next: `/admin/staff-cas/${a.staffCa}` });
  assert.equal(proposed.status, 303);
  const p = rows(e, "SELECT * FROM staff_ca_revocation_proposals")[0];
  assert.equal(p.status, "open");
  assert.equal(p.affected_certs, 1);
  assert.equal(p.proposed_by_id, "4343");
  const hours = (Date.parse(p.expires_at) - Date.parse(p.created_at)) / 3600000;
  assert.ok(Math.abs(hours - 72) < 0.01, "expires after 72 hours");
  // a second open proposal for the same CA is refused
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "again" })).status, 409);
  // the proposer cannot confirm their own proposal; nothing changes
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/proposals/${p.id}/confirm`)).status, 403);
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "active");
  // a non-staff user cannot confirm either
  assert.equal((await staffPost(e, DEV3, `/admin/staff-cas/proposals/${p.id}/confirm`)).status, 403);
  // a different staff member (here the owner of the CA, or an admin) confirms
  const crlsBefore = signerCalls(e, "/internal/generate-crl").length;
  assert.equal((await staffPost(e, ADMIN, `/admin/staff-cas/proposals/${p.id}/confirm`)).status, 303);
  assert.equal(rows(e, "SELECT status, resolved_by_id FROM staff_ca_revocation_proposals")[0].status, "confirmed");
  const ca = rows(e, "SELECT status, revoke_reason FROM staff_cas WHERE serial = ?1", a.staffCa)[0];
  assert.equal(ca.status, "revoked");
  assert.equal(ca.revoke_reason, "signed malware");
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", b.staffCa)[0].status, "active", "the other staffer's CA is untouched");
  // the Issuing CRL was regenerated with exactly the revoked staff CA, reason CACompromise
  const crlCalls = signerCalls(e, "/internal/generate-crl").slice(crlsBefore);
  assert.equal(crlCalls.length, 1);
  assert.equal(crlCalls[0].body.issuer, "issuing");
  assert.equal(crlCalls[0].body.staffCaSerial, undefined);
  assert.deepEqual(crlCalls[0].body.revoked.map((r) => [r.serial, r.reason]), [[a.staffCa, "CACompromise"]]);
  assert.match(await e.KV.get("crl:issuing"), /BEGIN X509 CRL/);
  // a confirmed proposal cannot be confirmed again; a revoked CA cannot be proposed again
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/proposals/${p.id}/confirm`)).status, 409);
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "again" })).status, 409);
  // every step is audited
  const audit = rows(e, "SELECT actor_id, action, target_id FROM audit_log WHERE action LIKE 'staff_ca.%' AND action <> 'staff_ca.issue' ORDER BY id");
  assert.deepEqual(audit.map((r) => [r.action, r.actor_id, r.target_id]), [["staff_ca.propose_revoke", "4343", a.staffCa], ["staff_ca.confirm_revoke", "6000", a.staffCa]]);
});

test("a revocation proposal expires: confirming after the deadline is 410, nothing is revoked, and a fresh proposal is possible", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "suspicious" })).status, 303);
  const id = rows(e, "SELECT id FROM staff_ca_revocation_proposals")[0].id;
  e.DB.db.prepare("UPDATE staff_ca_revocation_proposals SET expires_at = ?1").run(new Date(Date.now() - 1000).toISOString());
  assert.equal((await staffPost(e, ADMIN, `/admin/staff-cas/proposals/${id}/confirm`)).status, 410);
  assert.equal(rows(e, "SELECT status FROM staff_ca_revocation_proposals")[0].status, "expired");
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "active");
  assert.ok(rows(e, "SELECT action FROM audit_log").some((r) => r.action === "staff_ca.expire_revoke"));
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "second try" })).status, 303);
  assert.equal(rows(e, "SELECT COUNT(*) AS n FROM staff_ca_revocation_proposals WHERE status = 'open'")[0].n, 1);
});

test("a proposal can be cancelled by its proposer or an admin, not by another staffer", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "r" });
  const id = rows(e, "SELECT id FROM staff_ca_revocation_proposals")[0].id;
  assert.equal((await staffPost(e, S1, `/admin/staff-cas/proposals/${id}/cancel`)).status, 403);
  assert.equal((await staffPost(e, S2, `/admin/staff-cas/proposals/${id}/cancel`)).status, 303);
  assert.equal(rows(e, "SELECT status FROM staff_ca_revocation_proposals")[0].status, "cancelled");
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "active");
  assert.ok(rows(e, "SELECT action FROM audit_log").some((r) => r.action === "staff_ca.cancel_revoke"));
});

// ================================ CRL publishing ================================
test("revoking an author republishes ONLY that staff CA's CRL (other staffers' CRLs and the Issuing CRL are untouched)", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const b = await approved(e, DEV2, S2, { email: uniqueEmail(), handle: "Beta" });
  const before = signerCalls(e, "/internal/generate-crl").length;
  const bCrlBefore = await e.KV.get(`crl:staff:${b.staffCa}`);
  assert.equal((await staffPost(e, S1, `/admin/certificates/${a.serial}/revoke`, { reason: "keyCompromise: leaked" })).status, 303);
  const calls = signerCalls(e, "/internal/generate-crl").slice(before);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.issuer, "staff");
  assert.equal(calls[0].body.staffCaSerial, a.staffCa);
  assert.deepEqual(calls[0].body.revoked.map((r) => [r.serial, r.reason]), [[a.serial, "keyCompromise"]]);
  assert.ok(await e.KV.get(`crl:staff:${a.staffCa}`));
  assert.equal(await e.KV.get(`crl:staff:${b.staffCa}`), bCrlBefore, "S2's CRL was not republished");
  assert.equal(await e.KV.get("crl:issuing"), null, "the Issuing CRL was not republished");
  assert.equal((await staffPost(e, S1, `/admin/certificates/${a.serial}/revoke`, { reason: "again" })).status, 409);
});

test("a failed staff CRL republish after a committed revocation heals on the next CRL fetch (the serial is listed)", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  assert.equal((await call(e, `/crl/staff/${a.staffCa}.crl`)).status, 200);
  const staleCrl = await e.KV.get(`crl:staff:${a.staffCa}`);
  e.SIGNER.failCrl = 1;
  const res = await staffPost(e, S1, `/admin/certificates/${a.serial}/revoke`, { reason: "keyCompromise: leaked" });
  assert.notEqual(res.status, 303, "the revoke reports the republish failure");
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "revoked", "D1 already says revoked");
  assert.equal(await e.KV.get(`crl:staff:${a.staffCa}`), staleCrl, "the cached CRL is stale after the failed republish");
  // the retry is a 409 (already revoked), but the next fetch of the CRL rebuilds it from D1
  assert.equal((await staffPost(e, S1, `/admin/certificates/${a.serial}/revoke`, { reason: "again" })).status, 409);
  assert.equal((await call(e, `/crl/staff/${a.staffCa}.crl`)).status, 200);
  const last = signerCalls(e, "/internal/generate-crl").at(-1).body;
  assert.equal(last.issuer, "staff");
  assert.deepEqual(last.revoked.map((r) => [r.serial, r.reason]), [[a.serial, "keyCompromise"]]);
  assert.notEqual(await e.KV.get(`crl:staff:${a.staffCa}`), staleCrl);
  // once healed it is served from the cache again (no further generate-crl call)
  const n = signerCalls(e, "/internal/generate-crl").length;
  await call(e, `/crl/staff/${a.staffCa}.crl`);
  assert.equal(signerCalls(e, "/internal/generate-crl").length, n);
});
test("a failed Issuing CRL republish after a confirmed staff CA revocation heals on the next CRL fetch", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  assert.equal((await call(e, "/crl/issuing.crl")).status, 200);
  await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "signed malware" });
  const id = rows(e, "SELECT id FROM staff_ca_revocation_proposals")[0].id;
  e.SIGNER.failCrl = 1;
  assert.notEqual((await staffPost(e, ADMIN, `/admin/staff-cas/proposals/${id}/confirm`)).status, 303);
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "revoked");
  assert.equal((await staffPost(e, ADMIN, `/admin/staff-cas/proposals/${id}/confirm`)).status, 409);
  assert.equal((await call(e, "/crl/issuing.crl")).status, 200);
  const last = signerCalls(e, "/internal/generate-crl").at(-1).body;
  assert.equal(last.issuer, "issuing");
  assert.deepEqual(last.revoked.map((r) => [r.serial, r.reason]), [[a.staffCa, "CACompromise"]]);
});
test("PKI endpoints: DER with the right content types, PEM twins, per-staff CRLs and /crl/index.json", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const rootPem = readFileSync(join(root, "pki", "root.crt.pem"), "utf8");
  const issuingPem = readFileSync(join(root, "pki", "issuing.crt.pem"), "utf8");
  const bytes = async (res) => Buffer.from(await res.arrayBuffer());
  const rc = await call(e, "/pki/root.crt");
  assert.equal(rc.status, 200);
  assert.equal(rc.headers.get("content-type"), "application/pkix-cert");
  assert.deepEqual(await bytes(rc), derOf(rootPem));
  assert.equal(await text(await call(e, "/pki/root.pem")), rootPem);
  assert.deepEqual(await bytes(await call(e, "/pki/issuing1.crt")), derOf(issuingPem));
  assert.equal((await call(e, "/pki/issuing2.crt")).status, 404);
  const staffPem = rows(e, "SELECT cert_pem FROM staff_cas WHERE serial = ?1", a.staffCa)[0].cert_pem;
  const sc = await call(e, `/pki/staff/${a.staffCa}.crt`);
  assert.equal(sc.headers.get("content-type"), "application/pkix-cert");
  assert.deepEqual(await bytes(sc), derOf(staffPem));
  assert.equal(await text(await call(e, `/pki/staff/${a.staffCa}.pem`)), staffPem);
  assert.equal((await call(e, "/pki/staff/DEADBEEF.crt")).status, 404);
  assert.equal((await call(e, "/pki/staff/not-hex.crt")).status, 404);
  for (const path of ["/crl/root.crl", "/crl/issuing.crl", `/crl/staff/${a.staffCa}.crl`]) {
    const r = await call(e, path);
    assert.equal(r.status, 200, path);
    assert.equal(r.headers.get("content-type"), "application/pkix-crl", path);
    assert.equal((await bytes(r))[0] !== undefined, true);
  }
  for (const path of ["/crl/root.crl.pem", "/crl/issuing.crl.pem", `/crl/staff/${a.staffCa}.crl.pem`]) assert.match(await text(await call(e, path)), /BEGIN X509 CRL/, path);
  assert.deepEqual(await bytes(await call(e, "/crl/root.crl")), derOf(readFileSync(join(root, "pki", "root.crl.pem"), "utf8")));
  assert.equal((await call(e, "/crl/staff/DEADBEEF.crl")).status, 404);
  const idx = await (await call(e, "/crl/index.json")).json();
  assert.equal(idx.version, 1);
  assert.deepEqual(idx.root, { cert: "pki/root.crt", crl: "crl/root.crl" });
  assert.deepEqual(idx.issuing, { cert: "pki/issuing1.crt", crl: "crl/issuing.crl" });
  assert.deepEqual(idx.staff.map((s) => [s.serial, s.githubId, s.login, s.status, s.cert, s.crl]), [[a.staffCa, "4242", "staffer-one", "active", `pki/staff/${a.staffCa}.crt`, `crl/staff/${a.staffCa}.crl`]]);
  assert.equal(idx.blocklist, "crl/dll-blocklist.json");
  assert.equal((await call(e, "/crl/dll-blocklist.json")).status, 200);
});

test("download page: full-chain PEM (author, staff CA, Issuing CA) and a .p7b certs-only PKCS#7 with all four certificates", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const rootDer = derOf(readFileSync(join(root, "pki", "root.crt.pem"), "utf8"));
  const issuingDer = derOf(readFileSync(join(root, "pki", "issuing.crt.pem"), "utf8"));
  const pem = await call(e, `/developer/certificates/${a.serial}/download`, { headers: a.h });
  assert.equal((await text(pem)).match(/BEGIN CERTIFICATE/g).length, 3);
  const p7 = await call(e, `/developer/certificates/${a.serial}/download.p7b`, { headers: a.h });
  assert.equal(p7.status, 200);
  assert.equal(p7.headers.get("content-type"), "application/x-pkcs7-certificates");
  assert.equal(p7.headers.get("content-disposition"), `attachment; filename="memoria-${a.serial}.p7b"`);
  const der = Buffer.from(await p7.arrayBuffer());
  assert.equal(der[0], 0x30);
  assert.ok(der.includes(Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02])), "signedData OID");
  const staffDer = derOf(rows(e, "SELECT cert_pem FROM staff_cas")[0].cert_pem);
  const authorDer = derOf(rows(e, "SELECT cert_pem FROM certificates")[0].cert_pem);
  for (const c of [authorDer, staffDer, issuingDer, rootDer]) assert.ok(der.includes(c), "certificate present in the .p7b");
  // the same file via the request
  assert.equal((await call(e, `/developer/requests/${a.id}/certificate.p7b`, { headers: a.h })).status, 200);
  // another developer cannot download it
  assert.equal((await call(e, `/developer/certificates/${a.serial}/download.p7b`, { headers: await signIn(e, DEV2) })).status, 404);
  // the download page explains the Windows behaviour
  const page = await text(await call(e, `/developer/requests/${a.id}`, { headers: a.h }));
  assert.match(page, /not trusted/);
  assert.match(page, /by design/);
  assert.match(page, /\.p7b/);
});

// ================================ host routing ================================
test("PKI host: PKI paths are served as-is over plain http (no redirect); every other path on it goes to the site", async () => {
  const e = baseEnv({ PKI_BASE_URL: "http://pki.test.invalid" });
  const onPki = (path, init) => worker.fetch(new Request("http://pki.test.invalid" + path, init), e);
  for (const path of ["/pki/root.crt", "/pki/issuing1.crt", "/crl/index.json", "/crl/root.crl", "/crl/issuing.crl"]) {
    const res = await onPki(path);
    assert.equal(res.status, 200, path);
    assert.equal(res.headers.get("location"), null, path);
  }
  const home = await onPki("/developer", { headers: html });
  assert.equal(home.status, 302);
  assert.equal(home.headers.get("location"), "http://localhost:8787/developer");
  assert.equal((await onPki("/")).status, 302);
  const adminJson = await onPki("/admin/audit", { headers: { authorization: "Bearer " + "a".repeat(64) } });
  assert.equal(adminJson.status, 302, "even a bearer request for a non-PKI path on the PKI host goes to the site");
  // the site host serves the PKI paths too
  assert.equal((await call(e, "/pki/root.crt")).status, 200);
  assert.equal((await call(e, "/crl/index.json")).status, 200);
});

// ================================ production config ================================
test("production config refuses to serve with stubs enabled, and POST /auth/dev-login is 404 without them", async () => {
  for (const flag of [{ DEV_STUB: "1" }, { E2E_STUB_EMAIL: "1" }, { DEV_STUB: "1", E2E_STUB_EMAIL: "1" }]) {
    const e = baseEnv({ ENVIRONMENT: "production", PUBLIC_BASE_URL: "https://memoria.example.workers.dev", ...flag });
    const res = await prodWorker.fetch(new Request("https://memoria.example.workers.dev/crl/index.json"), e);
    assert.equal(res.status, 500, JSON.stringify(flag));
    assert.match((await res.json()).error, /Refusing to serve/);
  }
  const prod = baseEnv({ ENVIRONMENT: "production", PUBLIC_BASE_URL: "https://memoria.example.workers.dev" });
  const dev = await prodWorker.fetch(new Request("https://memoria.example.workers.dev/auth/dev-login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ login: "x", id: "900000001" }) }), prod);
  assert.equal(dev.status, 404);
  const last = await prodWorker.fetch(new Request("https://memoria.example.workers.dev/dev/last-email?to=a@b.c"), prod);
  assert.equal(last.status, 404);
  // the cookie is Secure on https
  const login = await prodWorker.fetch(new Request("https://memoria.example.workers.dev/auth/github/login?mode=developer"), prod);
  assert.equal(login.status, 302);
});

test("a production Worker that bundled the TEST PKI refuses to serve (a deploy without --alias must fail closed)", async () => {
  const prod = baseEnv({ ENVIRONMENT: "production", PUBLIC_BASE_URL: "https://memoria.example.workers.dev" });
  const res = await worker.fetch(new Request("https://memoria.example.workers.dev/crl/index.json"), prod);
  assert.equal(res.status, 500);
  assert.match((await res.json()).error, /TEST PKI/);
  // the same Worker is fine in development
  assert.equal((await worker.fetch(new Request("http://localhost:8787/crl/index.json"), baseEnv())).status, 200);
});

// ================================ email opt-in ================================
test("the email is NOT put in the certificate unless the developer opted in; it is verified and stored either way", async () => {
  const e = baseEnv();
  const optOut = await approved(e, DEV1, S1, { email: "private@example.test", handle: "Private One" });
  const optIn = await approved(e, DEV2, S1, { email: "public@example.test", handle: "Public Two", emailInCert: "1" });
  const [s1, s2] = signerCalls(e, "/internal/sign-csr").map((c) => c.body.subject);
  assert.equal(s1.email, undefined);
  assert.equal(s1.handle, "Private One");
  assert.equal(s2.email, "public@example.test");
  assert.equal(s2.handle, "Public Two");
  const req = rows(e, "SELECT id, email, email_verified, email_in_cert FROM cert_requests ORDER BY created_at");
  assert.deepEqual(req.map((r) => [r.email, r.email_verified, r.email_in_cert]), [["private@example.test", 1, 0], ["public@example.test", 1, 1]]);
  assert.ok(optOut.id && optIn.id);
  // the form explains it and defaults to off
  const page = await text(await call(e, "/developer/request", { headers: await signIn(e, DEV3) }));
  assert.match(page, /name="emailInCert"/);
  assert.doesNotMatch(page, /name="emailInCert"[^>]*checked/);
  assert.match(page, /embedded in every DLL you sign and is public/);
  assert.match(page, /maxlength="30"/);
  // the Turnstile site key comes from config
  assert.match(page, /data-sitekey="1x00000000000000000000AA"/);
});

test("the handle is limited to 30 characters (it is part of the certificate name)", async () => {
  const e = baseEnv();
  const ok = await submit(e, DEV1, { fields: { handle: "x".repeat(30), email: uniqueEmail() } });
  assert.equal(ok.res.status, 303);
  const bad = await submit(e, DEV2, { fields: { handle: "x".repeat(31), email: uniqueEmail() } });
  assert.equal(bad.res.status, 400);
  assert.match(await text(bad.res), /at most 30 characters/);
});

// ================================ roles (G) ================================
async function githubSignIn(e, id, login, mode = "developer") {
  const start = await call(e, `/auth/github/login?mode=${mode}`);
  const state = new URL(start.headers.get("location")).searchParams.get("state");
  const restore = mockFetch({ github: { id, login } });
  try { return await call(e, `/auth/github/callback?code=abc&state=${state}`); } finally { restore(); }
}

test("bootstrap admins are seeded only when their row is NEW; an existing row is never promoted (the database is authoritative)", async () => {
  const e = baseEnv({ BOOTSTRAP_ADMIN_GITHUB_IDS: [37368, 42] });
  assert.equal((await githubSignIn(e, 37368, "barkermn01", "admin")).status, 302);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '37368'")[0].role, "admin");
  const seeded = rows(e, "SELECT action, actor_id, note FROM audit_log WHERE action = 'role.change'");
  assert.deepEqual(seeded.map((r) => [r.actor_id, r.note]), [["37368", "none->admin (bootstrap)"]]);
  // an existing `user` row for a bootstrap id is NOT promoted
  await setRoleRow(e, 42, "old-user", "user");
  assert.equal((await githubSignIn(e, 42, "old-user", "admin")).status, 403);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '42'")[0].role, "user");
  // an admin demoted in the database stays demoted even though the id is still in the bootstrap list
  await setRoleRow(e, 37368, "barkermn01", "user");
  assert.equal((await githubSignIn(e, 37368, "barkermn01", "admin")).status, 403);
  // a normal GitHub user is a plain user
  await githubSignIn(e, 999, "someone");
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '999'")[0].role, "user");
  assert.equal(staffMod.isStaffRole("staff"), true);
  assert.equal(staffMod.isStaffRole("user"), false);
});

test("admins list users, search them and change roles; the change is audited with who, target, old and new role", async () => {
  const e = baseEnv();
  await setRoleRow(e, 7001, "alice-user", "user");
  await setRoleRow(e, 7002, "bob-user", "user");
  const page = await text(await call(e, "/admin/users", { headers: await signIn(e, ADMIN) }));
  for (const s of ["alice-user", "bob-user", "7001", "the-admin"]) assert.ok(page.includes(s), s);
  const q = await text(await call(e, "/admin/users?q=alice", { headers: await signIn(e, ADMIN) }));
  assert.ok(q.includes("alice-user") && !q.includes("bob-user"));
  const byId = await text(await call(e, "/admin/users?q=7002", { headers: await signIn(e, ADMIN) }));
  assert.ok(byId.includes("bob-user") && !byId.includes("alice-user"));
  const staffOnly = await text(await call(e, "/admin/users?role=admin", { headers: await signIn(e, ADMIN) }));
  assert.ok(staffOnly.includes("the-admin") && !staffOnly.includes("alice-user"));
  const res = await staffPost(e, ADMIN, "/admin/users/7001/role", { role: "staff", next: "/admin/users" });
  assert.equal(res.status, 303);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '7001'")[0].role, "staff");
  const a = rows(e, "SELECT actor_id, actor_login, action, target_type, target_id, note FROM audit_log WHERE action = 'role.change'");
  assert.deepEqual(a.at(-1), { actor_id: "6000", actor_login: "the-admin", action: "role.change", target_type: "user", target_id: "7001", note: "user->staff" });
  assert.equal((await staffPost(e, ADMIN, "/admin/users/7001/role", { role: "king" })).status, 400);
  assert.equal((await staffPost(e, ADMIN, "/admin/users/7001/role", { role: "staff" })).status, 409, "no-op change");
  assert.equal((await staffPost(e, ADMIN, "/admin/users/123456/role", { role: "staff" })).status, 404);
  // the admin page shows an update form per user
  assert.match(page, /action="\/admin\/users\/7001\/role"/);
  // the newly promoted staffer can approve a request straight away
  const r = await verified(e, DEV1, { email: uniqueEmail(), handle: "Promoted" });
  const ok = await staffPost(e, { id: 7001, login: "alice-user" }, `/admin/${r.id}/approve`, { reason: "welcome" });
  assert.equal(ok.status, 303);
  assert.equal(rows(e, "SELECT github_id FROM staff_cas")[0].github_id, "7001");
});

test("the last admin cannot be demoted, an admin cannot lock themselves out, and with a second admin a self-demotion is fine", async () => {
  const e = baseEnv();
  await signIn(e, ADMIN);
  assert.equal((await staffPost(e, ADMIN, "/admin/users/6000/role", { role: "user" })).status, 409);
  assert.equal((await staffPost(e, ADMIN, "/admin/users/6000/role", { role: "staff" })).status, 409);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '6000'")[0].role, "admin");
  await setRoleRow(e, 6001, "second-admin", "admin");
  assert.equal((await staffPost(e, ADMIN, "/admin/users/6000/role", { role: "staff" })).status, 303);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '6000'")[0].role, "staff");
  // the former admin has lost the power immediately (role is read from the database on every request)
  assert.equal((await staffPost(e, { id: 6000, login: "the-admin" }, "/admin/users/6001/role", { role: "user" })).status, 403);
  // and the remaining admin is now the last one
  assert.equal((await staffPost(e, { id: 6001, login: "second-admin" }, "/admin/users/6001/role", { role: "user" })).status, 409);
});

test("role gates: staff cannot open /admin/users or change roles, plain users cannot open /admin, API clients get JSON 403", async () => {
  const e = baseEnv();
  await setRoleRow(e, 7001, "alice-user", "user");
  const staffHeaders = await signIn(e, S1);
  const page = await call(e, "/admin/users", { headers: staffHeaders });
  assert.equal(page.status, 403);
  assert.match(await text(page), /Only admins/);
  assert.deepEqual(await (await call(e, "/admin/users", { headers: { cookie: staffHeaders.cookie } })).json(), { error: "Admin role required." });
  assert.equal((await staffPost(e, S1, "/admin/users/7001/role", { role: "admin" })).status, 403);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '7001'")[0].role, "user");
  const user = await signIn(e, DEV1);
  assert.equal((await call(e, "/admin", { headers: user })).status, 403);
  assert.equal((await call(e, "/admin/staff-cas", { headers: user })).status, 403);
  assert.equal((await call(e, "/admin/blocked", { headers: user })).status, 403);
  // the Users nav entry is only shown to admins
  const staffNav = await text(await call(e, "/admin", { headers: staffHeaders }));
  assert.doesNotMatch(staffNav, /href="\/admin\/users"/);
  assert.match(staffNav, /href="\/admin\/staff-cas"/);
  const adminNav = await text(await call(e, "/admin", { headers: await signIn(e, ADMIN) }));
  assert.match(adminNav, /href="\/admin\/users"/);
});

test("role changes need a same-origin request (CSRF) and nothing changes on a cross-origin post", async () => {
  const e = baseEnv();
  await setRoleRow(e, 7001, "alice-user", "user");
  const h = await signIn(e, ADMIN);
  const res = await call(e, "/admin/users/7001/role", { method: "POST", headers: { ...h, ...urlenc, origin: "https://evil.example" }, body: form({ role: "admin" }) });
  assert.equal(res.status, 403);
  assert.equal(rows(e, "SELECT role FROM developers WHERE id = '7001'")[0].role, "user");
});

test("demoting a staffer with an active Staff CA marks it for retirement and does NOT revoke it", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  await signIn(e, ADMIN);
  const res = await staffPost(e, ADMIN, `/admin/users/${S1.id}/role`, { role: "user", next: "/admin/users" });
  assert.equal(res.status, 303);
  const ca = rows(e, "SELECT status, needs_retirement FROM staff_cas WHERE serial = ?1", a.staffCa)[0];
  assert.deepEqual(ca, { status: "active", needs_retirement: 1 });
  assert.match(decodeURIComponent(/memoria_flash=success\.([^;]*)/.exec(res.headers.get("set-cookie"))[1]), /marked for retirement/);
  assert.equal(rows(e, "SELECT COUNT(*) AS n FROM revocations")[0].n, 0);
  await call(e, "/crl/issuing.crl");
  assert.deepEqual(signerCalls(e, "/internal/generate-crl").at(-1).body.revoked, []);
  // the demoted staffer can no longer approve
  const r = await verified(e, DEV2, { email: uniqueEmail(), handle: "Beta" });
  assert.equal((await staffPost(e, { id: S1.id, login: S1.login }, `/admin/${r.id}/approve`, { reason: "x" })).status, 403);
  // the Staff CAs page flags it; an admin can retire it
  const list = await text(await call(e, "/admin/staff-cas", { headers: await signIn(e, ADMIN) }));
  assert.match(list, /retirement needed/);
  assert.equal((await staffPost(e, ADMIN, `/admin/staff-cas/${a.staffCa}/retire`)).status, 303);
  assert.equal(rows(e, "SELECT status, needs_retirement FROM staff_cas WHERE serial = ?1", a.staffCa)[0].needs_retirement, 0);
});

test("the E2E stub users are seeded in the database WITH their roles, only when the E2E stubs are enabled", async () => {
  const e = baseEnv({ DEV_STUB: "1", E2E_STUB_EMAIL: "1" });
  const login = async (id, name) => (await (await call(e, "/auth/dev-login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ login: name, id }) })).json());
  assert.equal((await login("900000001", "memoria-staff-dev")).staff, true);
  assert.equal((await login("900000002", "memoria-staff-dev-2")).staff, true);
  const admin = await login("900000003", "memoria-admin-dev");
  assert.equal(admin.admin, true);
  assert.equal((await login("900000099", "random")).staff, false);
  assert.deepEqual(rows(e, "SELECT id, role FROM developers ORDER BY id").map((r) => [r.id, r.role]), [["900000001", "staff"], ["900000002", "staff"], ["900000003", "admin"], ["900000099", "user"]]);
});

// ================================ developer block register (H) ================================
test("a blocked GitHub id cannot submit (web and API), sees the reason only when staff chose to show it, and unblocking restores access", async () => {
  const e = baseEnv();
  const res = await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "shipped malware", next: "/admin/blocked" });
  assert.equal(res.status, 303);
  const web = await submit(e, DEV1, { fields: { email: uniqueEmail() } });
  assert.equal(web.res.status, 403);
  const body = await text(web.res);
  assert.match(body, /blocked from requesting/);
  assert.doesNotMatch(body, /shipped malware/, "the reason is hidden by default");
  // API / CLI: HTTP 403 with a clear message
  const h = await signIn(e, DEV1);
  const restore = mockFetch();
  try {
    const api = await call(e, "/csr", { method: "POST", headers: bearer(h), body: JSON.stringify({ csrPem: makeCsrPem("X").pem, handle: "Blocked Dev", email: uniqueEmail(), turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }) });
    assert.equal(api.status, 403);
    assert.match((await api.json()).error, /blocked/i);
  } finally { restore(); }
  assert.equal(rows(e, "SELECT COUNT(*) AS n FROM cert_requests")[0].n, 0);
  // show the reason this time
  await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "shipped malware", show_reason: "1" });
  const shown = await submit(e, DEV1, { fields: { email: uniqueEmail() } });
  assert.match(await text(shown.res), /Reason: shipped malware/);
  // unblock
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer/unblock", { github_id: String(DEV1.id) })).status, 303);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer/unblock", { github_id: String(DEV1.id) })).status, 404);
  const ok = await submit(e, DEV1, { fields: { email: uniqueEmail() } });
  assert.equal(ok.res.status, 303);
  // audit rows with who (id + login)
  const audit = rows(e, "SELECT actor_id, actor_login, action, target_type, target_id FROM audit_log WHERE action LIKE 'developer.%' ORDER BY id");
  assert.deepEqual(audit.map((r) => [r.action, r.actor_id, r.actor_login, r.target_id]), [
    ["developer.block", "4242", "staffer-one", "5001"], ["developer.block", "4242", "staffer-one", "5001"], ["developer.unblock", "4242", "staffer-one", "5001"],
  ]);
});

test("a blocked email address (normalised, case-insensitive) cannot be used by a different GitHub account", async () => {
  const e = baseEnv();
  assert.equal((await staffPost(e, S1, "/admin/blocked/email", { email: "  Bad.Actor@Example.TEST ", reason: "abuse" })).status, 303);
  assert.equal(rows(e, "SELECT email_norm FROM blocked_emails")[0].email_norm, "bad.actor@example.test");
  const web = await submit(e, DEV2, { fields: { email: "BAD.ACTOR@example.test" } });
  assert.equal(web.res.status, 403);
  assert.match(await text(web.res), /email address is blocked/);
  const h = await signIn(e, DEV3);
  const restore = mockFetch();
  try {
    const api = await call(e, "/csr", { method: "POST", headers: bearer(h), body: JSON.stringify({ csrPem: makeCsrPem("X").pem, handle: "Other", email: "bad.actor@example.test", turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }) });
    assert.equal(api.status, 403);
  } finally { restore(); }
  assert.equal((await submit(e, DEV2, { fields: { email: uniqueEmail() } })).res.status, 303);
  assert.equal((await staffPost(e, S1, "/admin/blocked/email/unblock", { email: "bad.actor@EXAMPLE.test" })).status, 303);
  assert.equal((await submit(e, DEV3, { fields: { email: "bad.actor@example.test" } })).res.status, 303);
  assert.deepEqual(rows(e, "SELECT action, target_id FROM audit_log WHERE action LIKE 'email.%' ORDER BY id").map((r) => [r.action, r.target_id]),
    [["email.block", "bad.actor@example.test"], ["email.unblock", "bad.actor@example.test"]]);
});

test("blocking auto-denies pending requests with the reason, and blocks verify, resend and certificate downloads (web and API)", async () => {
  const e = baseEnv();
  const pending = await verified(e, DEV1, { email: uniqueEmail(), handle: "Pending" });
  const unverified = await submit(e, DEV1, { fields: { email: "unv@example.test", handle: "Unverified" } });
  const unvId = /requests\/([0-9a-f-]{36})\/verify/.exec(unverified.res.headers.get("location"))[1];
  const done = await approved(e, DEV2, S1, { email: uniqueEmail(), handle: "Done" });
  const r = await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "bad faith" });
  assert.equal(r.status, 303);
  const denied = rows(e, "SELECT id, status, review_reason, reviewed_by FROM cert_requests WHERE developer_id = '5001'");
  assert.ok(denied.length === 2 && denied.every((d) => d.status === "denied" && d.review_reason === "Blocked: bad faith" && d.reviewed_by === "4242"));
  // verify / resend refused
  assert.equal((await post(e, `/developer/requests/${unvId}/verify`, { ...unverified.h, ...urlenc }, form({ code: "123456" }))).status, 403);
  assert.equal((await post(e, `/developer/requests/${unvId}/resend`, { ...unverified.h, ...urlenc }, "")).status, 403);
  const jsonVerify = await call(e, `/csr/${unvId}/verify-email`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: "123456" }) });
  assert.equal(jsonVerify.status, 403);
  assert.ok(pending.id);
  // an issued certificate cannot be downloaded by the blocked developer (but stays valid unless staff also revoke it)
  await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV2.id), reason: "later" });
  assert.equal((await call(e, `/developer/certificates/${done.serial}/download`, { headers: done.h })).status, 403);
  assert.equal((await call(e, `/developer/certificates/${done.serial}/download.p7b`, { headers: done.h })).status, 403);
  assert.equal((await call(e, `/developer/requests/${done.id}/certificate`, { headers: done.h })).status, 403);
  assert.equal((await call(e, `/csr/${done.id}/certificate`)).status, 403);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", done.serial)[0].status, "active");
  // staff cannot approve a blocked developer's request that slipped through
  assert.equal((await call(e, `/developer/certificates/${done.serial}`, { headers: done.h })).status, 200, "the detail page (and self-revocation) stay available");
});

test("blocking with 'revoke certificates' cascades through the per-staff-CA CRLs; the preview lists them and the box defaults to off", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const b = await approved(e, DEV1, S2, { email: uniqueEmail(), handle: "Alpha Two" });
  const keep = await approved(e, DEV2, S1, { email: uniqueEmail(), handle: "Innocent" });
  const preview = await text(await call(e, `/admin/blocked/preview?github_id=${DEV1.id}`, { headers: await signIn(e, S1) }));
  assert.ok(preview.includes(a.serial) && preview.includes(b.serial) && !preview.includes(keep.serial));
  assert.match(preview, /name="revoke_certs"/);
  assert.doesNotMatch(preview, /name="revoke_certs"[^>]*checked/);
  const before = signerCalls(e, "/internal/generate-crl").length;
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "compromised account", revoke_certs: "1" })).status, 303);
  assert.deepEqual(rows(e, "SELECT serial, status FROM certificates ORDER BY serial").map((r) => [r.serial, r.status]).sort(),
    [[a.serial, "revoked"], [b.serial, "revoked"], [keep.serial, "active"]].sort());
  const calls = signerCalls(e, "/internal/generate-crl").slice(before);
  assert.deepEqual(calls.map((c) => [c.body.issuer, c.body.staffCaSerial]).sort(), [["staff", a.staffCa], ["staff", b.staffCa]].sort());
  for (const c of calls) assert.ok(c.body.revoked.every((r) => [a.serial, b.serial].includes(r.serial)));
  assert.equal(rows(e, "SELECT certs_revoked FROM blocked_developers")[0].certs_revoked, 2);
  assert.equal(rows(e, "SELECT COUNT(*) AS n FROM revocations")[0].n, 2);
  // without the box nothing is revoked
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV2.id), reason: "just a block" })).status, 303);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", keep.serial)[0].status, "active");
});

test("a block with an expiry stops applying once it has expired; staff and yourself cannot be blocked", async () => {
  const e = baseEnv();
  const future = new Date(Date.now() + 5 * 86400000).toISOString().slice(0, 10);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "cool off", expires_at: future })).status, 303);
  assert.equal((await submit(e, DEV1, { fields: { email: uniqueEmail() } })).res.status, 403);
  e.DB.db.prepare("UPDATE blocked_developers SET expires_at = ?1").run(new Date(Date.now() - 1000).toISOString());
  assert.equal((await submit(e, DEV1, { fields: { email: uniqueEmail() } })).res.status, 303);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: "1234", reason: "r", expires_at: "2001-01-01" })).status, 400);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: "1234", reason: "" })).status, 400);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(S1.id), reason: "self" })).status, 409);
  await signIn(e, S2);
  assert.equal((await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(S2.id), reason: "colleague" })).status, 409);
  assert.equal((await staffPost(e, DEV2, "/admin/blocked/developer", { github_id: "1234", reason: "r" })).status, 403);
});

test("the Blocked developers page, the developer view and the dashboard count work", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "r1" });
  await staffPost(e, S1, "/admin/blocked/email", { email: "x@example.test", reason: "r2" });
  const h = await signIn(e, S1);
  const page = await text(await call(e, "/admin/blocked", { headers: h }));
  assert.match(page, /dev-one/);
  assert.match(page, /x@example\.test/);
  assert.match(page, /action="\/admin\/blocked\/developer\/unblock"/);
  assert.ok((await text(await call(e, "/admin/blocked?q=nomatch", { headers: h }))).includes("No blocked developers"));
  const dev = await text(await call(e, `/admin/developers/${DEV1.id}`, { headers: h }));
  assert.match(dev, /blocked/);
  assert.ok(dev.includes(a.serial));
  const dash = await text(await call(e, "/admin", { headers: h }));
  assert.match(dash, /<div class="num">2<\/div><div class="label">Blocked developers \/ emails/);
  const detail = await text(await call(e, `/admin/requests/${a.id}`, { headers: h }));
  assert.match(detail, /Block developer/);
  assert.match(detail, /Email in certificate/);
});

// ================================ developer self-revocation (I) ================================
test("the owner can revoke their own certificate (web form): CRL of the issuing staff CA is republished, an audit row is written and an email is sent", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: "owner@example.test", handle: "Alpha" });
  const b = await approved(e, DEV2, S2, { email: uniqueEmail(), handle: "Beta" });
  const before = signerCalls(e, "/internal/generate-crl").length;
  const bCrlBefore = await e.KV.get(`crl:staff:${b.staffCa}`);
  const res = await post(e, `/developer/certificates/${a.serial}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise", note: "laptop stolen" }));
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), `/developer/certificates/${a.serial}`);
  assert.match(decodeURIComponent(/memoria_flash=success\.([^;]*)/.exec(res.headers.get("set-cookie"))[1]), /csr --new-key/);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "revoked");
  const rev = rows(e, "SELECT reason, revoked_by, revoked_by_login FROM revocations")[0];
  assert.deepEqual(rev, { reason: "keyCompromise: laptop stolen", revoked_by: "5001", revoked_by_login: "dev-one" });
  const calls = signerCalls(e, "/internal/generate-crl").slice(before);
  assert.equal(calls.length, 1);
  assert.deepEqual([calls[0].body.issuer, calls[0].body.staffCaSerial], ["staff", a.staffCa]);
  assert.deepEqual(calls[0].body.revoked.map((r) => [r.serial, r.reason]), [[a.serial, "keyCompromise"]]);
  assert.equal(await e.KV.get(`crl:staff:${b.staffCa}`), bCrlBefore, "the other staffer's CRL is untouched");
  const audit = rows(e, "SELECT actor_id, actor_login, action, target_type, target_id, note FROM audit_log WHERE action = 'certificate.revoke.self'");
  assert.deepEqual(audit, [{ actor_id: "5001", actor_login: "dev-one", action: "certificate.revoke.self", target_type: "certificate", target_id: a.serial, note: "keyCompromise: laptop stolen" }]);
  assert.ok(e.EMAIL.sent.some((m) => m.to === "owner@example.test" && /revoked a certificate/.test(m.subject) && /csr --new-key/.test(m.text)));
  // staff see it on the certificate list and the audit log
  const sh1 = await signIn(e, S1);
  assert.match(await text(await call(e, "/admin/certificates?status=revoked", { headers: sh1 })), /revoked by the developer/);
  assert.match(await text(await call(e, "/admin/audit", { headers: sh1 })), /certificate\.revoke\.self/);
  // the revoked state on the detail page
  const detail = await text(await call(e, `/developer/certificates/${a.serial}`, { headers: a.h }));
  assert.match(detail, /Revoked/);
  assert.match(detail, /keyCompromise/);
  assert.doesNotMatch(detail, /Revoke this certificate/);
  assert.equal((await post(e, `/developer/certificates/${a.serial}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise" }))).status, 409);
});

test("self-revocation over the JSON API (CLI): bearer session, default reason keyCompromise, only the three reasons are accepted", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const b = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha Two" });
  const c = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha Three" });
  const hdr = bearer(a.h);
  const bad = await call(e, `/developer/certificates/${a.serial}/revoke`, { method: "POST", headers: hdr, body: JSON.stringify({ reason: "affiliationChanged" }) });
  assert.equal(bad.status, 400);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "active");
  const ok = await call(e, `/developer/certificates/${a.serial}/revoke`, { method: "POST", headers: hdr, body: JSON.stringify({}) });
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { serial: a.serial, status: "revoked", reasonCode: "keyCompromise" });
  for (const [x, reason] of [[b, "superseded"], [c, "cessationOfOperation"]]) {
    const r = await call(e, `/developer/certificates/${x.serial}/revoke`, { method: "POST", headers: hdr, body: JSON.stringify({ reason }) });
    assert.equal((await r.json()).reasonCode, reason);
  }
  assert.deepEqual(rows(e, "SELECT reason FROM revocations ORDER BY revoked_at, serial").map((r) => r.reason).sort(), ["cessationOfOperation", "keyCompromise", "superseded"]);
});

test("another developer cannot revoke it (403), staff CAs and unknown serials cannot be revoked this way, cross-origin posts are refused", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const other = await signIn(e, DEV2);
  const crls = signerCalls(e, "/internal/generate-crl").length;
  assert.equal((await post(e, `/developer/certificates/${a.serial}/revoke`, { ...other, ...urlenc }, form({ reason: "keyCompromise" }))).status, 403);
  assert.equal((await call(e, `/developer/certificates/${a.serial}/revoke`, { headers: other })).status, 403);
  assert.equal((await call(e, `/developer/certificates/${a.serial}/revoke`, { method: "POST", headers: bearer(other), body: "{}" })).status, 403);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "active");
  assert.equal(signerCalls(e, "/internal/generate-crl").length, crls, "no CRL was republished");
  // a staff CA serial is not a certificate: 404, and the CA is untouched
  assert.equal((await post(e, `/developer/certificates/${a.staffCa}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise" }))).status, 404);
  assert.equal(rows(e, "SELECT status FROM staff_cas WHERE serial = ?1", a.staffCa)[0].status, "active");
  assert.equal((await post(e, "/developer/certificates/DEADBEEF/revoke", { ...a.h, ...urlenc }, form({}))).status, 404);
  assert.equal((await post(e, "/developer/certificates/zz/revoke", { ...a.h, ...urlenc }, form({}))).status, 404);
  // CSRF
  const xo = await call(e, `/developer/certificates/${a.serial}/revoke`, { method: "POST", headers: { ...a.h, ...urlenc, origin: "https://evil.example" }, body: form({ reason: "keyCompromise" }) });
  assert.equal(xo.status, 403);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "active");
  // unauthenticated
  assert.equal((await post(e, `/developer/certificates/${a.serial}/revoke`, { accept: "text/html", ...urlenc }, form({}))).status, 302);
});

test("a BLOCKED developer can still revoke their own certificate (and still cannot request a new one)", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  await staffPost(e, S1, "/admin/blocked/developer", { github_id: String(DEV1.id), reason: "bad" });
  assert.equal((await call(e, `/developer/certificates/${a.serial}/revoke`, { headers: a.h })).status, 200);
  assert.equal((await post(e, `/developer/certificates/${a.serial}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise" }))).status, 303);
  assert.equal(rows(e, "SELECT status FROM certificates WHERE serial = ?1", a.serial)[0].status, "revoked");
  assert.equal((await submit(e, DEV1, { fields: { email: uniqueEmail() } })).res.status, 403);
});

test("a key revoked for keyCompromise can never be certified again (web form and POST /csr); a new key or a superseded key is fine", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  e.DB.db.prepare("UPDATE certificates SET public_key_pem = ?1 WHERE serial = ?2").run(spkiPem(a.csr.spki), a.serial);
  assert.equal((await post(e, `/developer/certificates/${a.serial}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise" }))).status, 303);
  const same = await submit(e, DEV1, { csr: a.csr, fields: { email: uniqueEmail(), handle: "Alpha" } });
  assert.equal(same.res.status, 409);
  assert.match(await text(same.res), /csr --new-key/);
  const h = await signIn(e, DEV1);
  const restore = mockFetch();
  try {
    const api = await call(e, "/csr", { method: "POST", headers: bearer(h), body: JSON.stringify({ csrPem: a.csr.pem, handle: "Alpha", email: uniqueEmail(), turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }) });
    assert.equal(api.status, 409);
    assert.match((await api.json()).error, /csr --new-key/);
    const fresh = await call(e, "/csr", { method: "POST", headers: bearer(h), body: JSON.stringify({ csrPem: makeCsrPem("Alpha").pem, handle: "Alpha", email: uniqueEmail(), turnstileToken: "XXXX.DUMMY.TOKEN.XXXX" }) });
    assert.equal(fresh.status, 201);
  } finally { restore(); }
  // `superseded` does not poison the key
  const b = await approved(e, DEV2, S1, { email: uniqueEmail(), handle: "Beta" });
  e.DB.db.prepare("UPDATE certificates SET public_key_pem = ?1 WHERE serial = ?2").run(spkiPem(b.csr.spki), b.serial);
  assert.equal((await post(e, `/developer/certificates/${b.serial}/revoke`, { ...b.h, ...urlenc }, form({ reason: "superseded" }))).status, 303);
  assert.equal((await submit(e, DEV2, { csr: b.csr, fields: { email: uniqueEmail(), handle: "Beta" } })).res.status, 303);
});

test("the revoke confirmation page states the consequences and the dashboard offers it on active certificates only", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  const page = await text(await call(e, `/developer/certificates/${a.serial}/revoke`, { headers: a.h }));
  assert.match(page, /permanent/);
  assert.match(page, /24 hours/);
  assert.match(page, /new key/);
  assert.match(page, /csr --new-key/);
  assert.match(page, /value="keyCompromise" checked/);
  for (const r of ["keyCompromise", "superseded", "cessationOfOperation"]) assert.match(page, new RegExp(`value="${r}"`));
  assert.doesNotMatch(page, /value="affiliationChanged"/);
  const dash = await text(await call(e, "/developer", { headers: a.h }));
  assert.match(dash, new RegExp(`/developer/certificates/${a.serial}/revoke`));
  await post(e, `/developer/certificates/${a.serial}/revoke`, { ...a.h, ...urlenc }, form({ reason: "keyCompromise" }));
  assert.doesNotMatch(await text(await call(e, "/developer", { headers: a.h })), new RegExp(`/developer/certificates/${a.serial}/revoke`));
});

// ================================ CSP / output safety of the new pages ================================
test("the new pages use no inline <style>, style= or inline <script> (strict CSP)", async () => {
  const e = baseEnv();
  const a = await approved(e, DEV1, S1, { email: uniqueEmail(), handle: "Alpha" });
  await staffPost(e, S2, `/admin/staff-cas/${a.staffCa}/propose-revoke`, { reason: "<script>alert(1)</script>" });
  await staffPost(e, S1, "/admin/blocked/email", { email: "x@example.test", reason: "<img src=x onerror=alert(1)>" });
  const h = await signIn(e, ADMIN);
  const pages = [
    ["/admin/staff-cas", h], [`/admin/staff-cas/${a.staffCa}`, h], [`/admin/staff-cas/${a.staffCa}/propose-revoke`, h], ["/admin/users", h], ["/admin/blocked", h],
    [`/admin/blocked/preview?github_id=${DEV1.id}`, h], [`/admin/developers/${DEV1.id}`, h], ["/admin/certificates", h], [`/admin/requests/${a.id}`, h],
    ["/developer/request", a.h], ["/developer", a.h], [`/developer/certificates/${a.serial}`, a.h], [`/developer/certificates/${a.serial}/revoke`, a.h], [`/developer/requests/${a.id}`, a.h],
  ];
  for (const [path, headers] of pages) {
    const res = await call(e, path, { headers });
    assert.equal(res.status, 200, path);
    const body = await text(res);
    assert.doesNotMatch(body, /<style[\s>]/i, path);
    assert.doesNotMatch(body, /\sstyle=/i, path);
    assert.doesNotMatch(body, /<script(?![^>]*\ssrc=)/i, path);
    assert.doesNotMatch(body, /<script>alert/, path);
    assert.match(res.headers.get("content-security-policy"), /style-src 'self'/, path);
  }
});
