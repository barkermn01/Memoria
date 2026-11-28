// Durable Object request rewriting for the staff CA key store. No `cloudflare:workers` import (node-testable).
//
//   prepare(): called BEFORE the container sees a request. Rejects any caller-supplied CA material and, for operations that need a
//              staff CA, loads + decrypts that staffer's key and injects `ca:{keyPem,certPem}`.
//   finish():  called on the container's successful response. For create-staff-ca it seals the new key into storage and strips it.
import { openKey, sealKey, type SealedKey } from "./keystore";

export class OpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** The subset of DurableObjectStorage used here. */
export interface KeyStorage {
  get(key: string): Promise<unknown>;
  put(key: string, value: unknown): Promise<void>;
}

export interface OpsEnv {
  STAFF_CA_KEK_B64?: string;
}


/** Field names a caller must never supply: CA material only ever comes from this Durable Object's storage. */
export const FORBIDDEN_FIELDS = ["ca", "keyPem", "caKeyPem"] as const;
const SERIAL_RE = /^[0-9A-F]{2,40}$/;
const storageKey = (serial: string) => `staffca:${serial}`;
/** The PUBLIC certificate is kept beside the sealed key (under its own storage key) so the API Worker never has to send CA material. */
const certStorageKey = (serial: string) => `staffcacert:${serial}`;

function assertNoCaMaterial(value: unknown, depth = 0): void {
  if (!value || typeof value !== "object" || depth > 6) return;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if ((FORBIDDEN_FIELDS as readonly string[]).includes(k)) throw new OpError(400, `Field '${k}' is not accepted.`);
    assertNoCaMaterial(v, depth + 1);
  }
}

function serialOf(body: Record<string, unknown>): string {
  const s = typeof body.staffCaSerial === "string" ? body.staffCaSerial.toUpperCase() : "";
  if (!SERIAL_RE.test(s) || s.length % 2) throw new OpError(400, "staffCaSerial is required.");
  return s;
}

async function loadCa(op: string, serial: string, storage: KeyStorage, env: OpsEnv): Promise<{ keyPem: string; certPem: string }> {
  const rec = (await storage.get(storageKey(serial))) as SealedKey | undefined;
  const certPem = (await storage.get(certStorageKey(serial))) as string | undefined;
  if (!rec || !certPem) throw new OpError(409, `staff CA key unavailable (${op})`);
  try {
    return { keyPem: await openKey(env.STAFF_CA_KEK_B64, serial, rec), certPem };
  } catch {
    // Wrong KEK, tampered or swapped record. Say nothing more specific.
    throw new OpError(409, `staff CA key unavailable (${op})`);
  }
}

export async function prepare(op: string, body: unknown, storage: KeyStorage, env: OpsEnv): Promise<Record<string, unknown>> {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new OpError(400, "JSON object body required.");
  const b = body as Record<string, unknown>;
  assertNoCaMaterial(b);
  if (op === "/internal/sign-csr") return { ...b, ca: await loadCa(op, serialOf(b), storage, env) };
  if (op === "/internal/generate-crl" && b.issuer === "staff") return { ...b, ca: await loadCa(op, serialOf(b), storage, env) };
  return b;
}

export async function finish(op: string, responseJson: unknown, storage: KeyStorage, env: OpsEnv): Promise<unknown> {
  if (op !== "/internal/create-staff-ca") return responseJson;
  const r = responseJson as { serial?: string; certPem?: string; keyPem?: string } & Record<string, unknown>;
  if (!r || typeof r.keyPem !== "string" || typeof r.serial !== "string" || typeof r.certPem !== "string") {
    throw new OpError(502, "signing service returned an unexpected create-staff-ca response");
  }
  const sealed = await sealKey(env.STAFF_CA_KEK_B64, r.serial, r.keyPem);
  await storage.put(certStorageKey(r.serial), r.certPem);
  await storage.put(storageKey(r.serial), sealed);
  const { keyPem: _dropped, ...publicFields } = r;
  return publicFields;
}
