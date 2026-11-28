// Sealed storage for staff CA private keys. No `cloudflare:workers` import so this runs under plain node in tests.
//
// AES-256-GCM, random 96-bit IV per record, key = STAFF_CA_KEK_B64 (a signing-Worker secret, exactly 32 bytes).
// AAD = "staffca:<serial>:v1" binds a record to its serial so a sealed key cannot be swapped between staff CAs.
// Records carry `v` so a later version (e.g. KEK rotation) can coexist.

export interface SealedKey {
  v: 1;
  iv: string; // base64
  ct: string; // base64 (ciphertext + 16-byte GCM tag)
}

const enc = new TextEncoder();

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const aad = (serial: string) => enc.encode(`staffca:${serial}:v1`);

async function importKek(kekB64: string | undefined): Promise<CryptoKey> {
  if (!kekB64) throw new Error("STAFF_CA_KEK_B64 is not configured.");
  let raw: Uint8Array;
  try {
    raw = unb64(kekB64.trim());
  } catch {
    throw new Error("STAFF_CA_KEK_B64 is not valid base64.");
  }
  if (raw.length !== 32) throw new Error("STAFF_CA_KEK_B64 must be exactly 32 bytes (base64).");
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function sealKey(kekB64: string | undefined, serial: string, pem: string): Promise<SealedKey> {
  const key = await importKek(kekB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(serial) }, key, enc.encode(pem)));
  return { v: 1, iv: b64(iv), ct: b64(ct) };
}

export async function openKey(kekB64: string | undefined, serial: string, record: SealedKey): Promise<string> {
  if (!record || record.v !== 1) throw new Error("Unsupported sealed key record.");
  const key = await importKek(kekB64);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(record.iv), additionalData: aad(serial) }, key, unb64(record.ct));
  return new TextDecoder().decode(plain);
}
