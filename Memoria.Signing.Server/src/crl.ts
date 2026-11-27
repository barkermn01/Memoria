import issuingCertPem from "../pki/issuing.crt.pem";
import rootCrlPem from "../pki/root.crl.pem";
import type { Env } from "./env";
import { generateCrl, signBlob, type CrlEntry } from "./signer";
import { HttpError, nowIso, pemToDerBase64 } from "./util";

const KV_ISSUING_CRL = "crl:issuing";
const KV_ISSUING_CRL_NUMBER = "crl:issuing:number";
const KV_ROOT_CRL = "crl:root";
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

export async function getRootCrl(env: Env): Promise<string> {
  // The Root CRL is produced once by tools/gen-test-pki.ps1 (Root signing is deliberately isolated and rare)
  // and published here via KV.
  const cached = await env.KV.get(KV_ROOT_CRL);
  if (cached) return cached;
  await env.KV.put(KV_ROOT_CRL, rootCrlPem);
  return rootCrlPem;
}

export async function getIssuingCrl(env: Env): Promise<string> {
  return (await env.KV.get(KV_ISSUING_CRL)) ?? (await publishIssuingCrl(env));
}

/** Rebuilds the Issuing CA CRL from the D1 revocations table (source of truth) and publishes it to KV. */
export async function publishIssuingCrl(env: Env): Promise<string> {
  const rows = await env.DB.prepare("SELECT serial, reason, revoked_at FROM revocations ORDER BY revoked_at").all<{
    serial: string; reason: string; revoked_at: string;
  }>();
  const revoked: CrlEntry[] = rows.results.map((r) => ({ serial: r.serial, revokedAt: r.revoked_at, reason: reasonCodeOf(r.reason) }));
  const number = Number((await env.KV.get(KV_ISSUING_CRL_NUMBER)) ?? "0") + 1;
  const { crlPem } = await generateCrl(env, revoked, number, CRL_DAYS);
  await env.KV.put(KV_ISSUING_CRL_NUMBER, String(number));
  await env.KV.put(KV_ISSUING_CRL, crlPem);
  return crlPem;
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
