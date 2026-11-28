import { issuingCertPem, rootCertPem, rootCrlPem } from "memoria-pki";
import type { Env } from "./env";
import { generateCrl, signBlob, type CrlEntry } from "./signer";
import { HttpError, nowIso, pemToDerBase64 } from "./util";

const KV_ISSUING_CRL = "crl:issuing";
const KV_ISSUING_CRL_NUMBER = "crl:issuing:number";
const KV_ISSUING_CRL_COUNT = "crl:issuing:count";
const KV_ROOT_CRL = "crl:root";
const kvStaffCrl = (serial: string) => `crl:staff:${serial}`;
const kvStaffCrlNumber = (serial: string) => `crl:staff:${serial}:number`;
const kvStaffCrlCount = (serial: string) => `crl:staff:${serial}:count`;
const KV_BLOCK_ENTRIES = "blocklist:entries";
const KV_BLOCK_SIGNED = "blocklist:signed";

/** PoC: CRLs are valid for a year and republished on every revocation. Production would also refresh on a schedule. */
const CRL_DAYS = 365;

export const REVOCATION_REASONS = [
  "unspecified", "keyCompromise", "CACompromise", "affiliationChanged", "superseded", "cessationOfOperation", "certificateHold",
] as const;

/** Reason stored in D1 as "<reasonCode>" or "<reasonCode>: free text". Only the code reaches the CRL. */
export function reasonCodeOf(reason: string): string {
  const code = reason.split(":")[0].trim();
  return (REVOCATION_REASONS as readonly string[]).includes(code) ? code : "unspecified";
}

/** DER bytes of a PEM document (first block). */
export function pemToDer(pem: string): Uint8Array {
  return Uint8Array.from(atob(pemToDerBase64(pem)), (c) => c.charCodeAt(0));
}

export const getRootCertPem = () => rootCertPem;
export const getIssuingCertPem = () => issuingCertPem;

export async function getRootCrl(env: Env): Promise<string> {
  // The Root CRL is produced offline (tools/gen-test-pki.ps1 for the test PKI, tools/root-sign-crl.ps1 for production; the Root
  // key is only ever used for that and for signing the Issuing CA) and published here via KV.
  const cached = await env.KV.get(KV_ROOT_CRL);
  if (cached && cached === rootCrlPem) return cached;
  await env.KV.put(KV_ROOT_CRL, rootCrlPem);
  return rootCrlPem;
}

export async function getIssuingCrl(env: Env): Promise<string> {
  // Self-healing: a revocation is committed to D1 BEFORE the CRL is republished, so if that republish failed the cached CRL is
  // behind D1. Compare the number of revoked staff CAs the cached CRL was built from and rebuild when it differs.
  const cached = await env.KV.get(KV_ISSUING_CRL);
  const current = (await env.DB.prepare("SELECT COUNT(*) AS n FROM staff_cas WHERE status = 'revoked'").first<{ n: number }>())?.n ?? 0;
  if (cached && (await env.KV.get(KV_ISSUING_CRL_COUNT)) === String(current)) return cached;
  return publishIssuingCrl(env);
}

/** Rebuilds the Issuing CA CRL (revoked STAFF CAs, reason CACompromise) from D1 and publishes it to KV. Retired staff CAs are NOT listed. */
export async function publishIssuingCrl(env: Env): Promise<string> {
  const rows = await env.DB.prepare("SELECT serial, revoked_at FROM staff_cas WHERE status = 'revoked' ORDER BY revoked_at").all<{ serial: string; revoked_at: string }>();
  const revoked: CrlEntry[] = rows.results.map((r) => ({ serial: r.serial, revokedAt: r.revoked_at, reason: "CACompromise" }));
  const number = Number((await env.KV.get(KV_ISSUING_CRL_NUMBER)) ?? "0") + 1;
  const { crlPem } = await generateCrl(env, "issuing", null, revoked, number, CRL_DAYS);
  await env.KV.put(KV_ISSUING_CRL_NUMBER, String(number));
  await env.KV.put(KV_ISSUING_CRL_COUNT, String(revoked.length));
  await env.KV.put(KV_ISSUING_CRL, crlPem);
  return crlPem;
}

export async function getStaffCrl(env: Env, serial: string): Promise<string> {
  // Self-healing (see getIssuingCrl): rebuild when D1 has more revocations than the cached CRL was built from.
  const cached = await env.KV.get(kvStaffCrl(serial));
  const current = (await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM revocations v JOIN certificates c ON c.serial = v.serial WHERE c.staff_ca_serial = ?1",
  ).bind(serial).first<{ n: number }>())?.n ?? 0;
  if (cached && (await env.KV.get(kvStaffCrlCount(serial))) === String(current)) return cached;
  return publishStaffCrl(env, serial);
}

/** Rebuilds ONE staff CA's CRL (revoked authors it issued) from D1 and publishes it. Revoking an author republishes only its own staff CA's CRL. */
export async function publishStaffCrl(env: Env, serial: string): Promise<string> {
  const known = await env.DB.prepare("SELECT serial FROM staff_cas WHERE serial = ?1").bind(serial).first();
  if (!known) throw new HttpError(404, "Unknown staff CA.");
  const rows = await env.DB.prepare(
    `SELECT v.serial, v.reason, v.revoked_at FROM revocations v JOIN certificates c ON c.serial = v.serial
      WHERE c.staff_ca_serial = ?1 ORDER BY v.revoked_at`,
  ).bind(serial).all<{ serial: string; reason: string; revoked_at: string }>();
  const revoked: CrlEntry[] = rows.results.map((r) => ({ serial: r.serial, revokedAt: r.revoked_at, reason: reasonCodeOf(r.reason) }));
  const number = Number((await env.KV.get(kvStaffCrlNumber(serial))) ?? "0") + 1;
  const { crlPem } = await generateCrl(env, "staff", serial, revoked, number, CRL_DAYS);
  await env.KV.put(kvStaffCrlNumber(serial), String(number));
  await env.KV.put(kvStaffCrlCount(serial), String(revoked.length));
  await env.KV.put(kvStaffCrl(serial), crlPem);
  return crlPem;
}

/**
 * GET /crl/index.json: tells the client which documents to fetch (paths are relative to the site/PKI base URL).
 * The client verifies every document against the embedded Root, so the index itself needs no signature.
 */
export async function crlIndex(env: Env): Promise<unknown> {
  const staff = (await env.DB.prepare("SELECT serial, github_id, login_snapshot, status FROM staff_cas ORDER BY created_at").all<{
    serial: string; github_id: string; login_snapshot: string; status: string;
  }>()).results;
  return {
    version: 1,
    generated: nowIso(),
    root: { cert: "pki/root.crt", crl: "crl/root.crl" },
    issuing: { cert: "pki/issuing1.crt", crl: "crl/issuing.crl" },
    staff: staff.map((s) => ({
      serial: s.serial, githubId: s.github_id, login: s.login_snapshot, status: s.status,
      cert: `pki/staff/${s.serial}.crt`, crl: `crl/staff/${s.serial}.crl`,
    })),
    blocklist: "crl/dll-blocklist.json",
  };
}
// ---- DLL hash blocklist --------------------------------------------------------------------------
export interface BlockEntry {
  sha256: string;
  reason: string;
}

export async function getBlocklistEntries(env: Env): Promise<BlockEntry[]> {
  return JSON.parse((await env.KV.get(KV_BLOCK_ENTRIES)) ?? "[]") as BlockEntry[];
}

export async function getSignedBlocklist(env: Env): Promise<string> {
  return (await env.KV.get(KV_BLOCK_SIGNED)) ?? (await publishBlocklist(env));
}

/**
 * Envelope format (consumed by Memoria.Signing Blocklist.ParseAndVerify):
 *   { payload: "<JSON text>", signature: "<base64 DER ECDSA-SHA256 over UTF-8 payload>", signerCertificate: "<base64 DER Issuing CA cert>" }
 *   payload: { version:1, generated:ISO-8601, entries:[{sha256: "<hex Authenticode PE hash>", reason}] }
 * The signature is made by the signing container with the Issuing CA key.
 */
export async function publishBlocklist(env: Env): Promise<string> {
  const entries = await getBlocklistEntries(env);
  const payload = JSON.stringify({ version: 1, generated: nowIso(), entries });
  const { signatureB64 } = await signBlob(env, payload);
  const envelope = JSON.stringify({ payload, signature: signatureB64, signerCertificate: pemToDerBase64(issuingCertPem) });
  await env.KV.put(KV_BLOCK_SIGNED, envelope);
  return envelope;
}

export async function addBlockEntry(env: Env, sha256: string, reason: string): Promise<void> {
  const h = sha256.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new HttpError(400, "sha256 must be 64 hex characters (the Authenticode PE hash).");
  const entries = (await getBlocklistEntries(env)).filter((e) => e.sha256 !== h);
  entries.push({ sha256: h, reason: reason.slice(0, 500) || "no reason given" });
  await env.KV.put(KV_BLOCK_ENTRIES, JSON.stringify(entries));
  await publishBlocklist(env);
}

export async function removeBlockEntry(env: Env, sha256: string): Promise<void> {
  const h = sha256.trim().toLowerCase();
  const entries = (await getBlocklistEntries(env)).filter((e) => e.sha256 !== h);
  await env.KV.put(KV_BLOCK_ENTRIES, JSON.stringify(entries));
  await publishBlocklist(env);
}
