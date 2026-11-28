import { hex } from "./util";

/**
 * Minimal read-only PKCS#10 parser, used ONLY to display a request (subject + public-key fingerprint) in the web UI.
 * It does not verify anything: proof of possession and the key type are checked by the signing container (validateCsr).
 */
interface Tlv { tag: number; start: number; headerLen: number; len: number }

function readTlv(b: Uint8Array, pos: number): Tlv {
  if (pos + 2 > b.length) throw new Error("truncated DER");
  const tag = b[pos];
  let len = b[pos + 1];
  let headerLen = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 3 || pos + 2 + n > b.length) throw new Error("bad DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | b[pos + 2 + i];
    headerLen = 2 + n;
  }
  if (pos + headerLen + len > b.length) throw new Error("truncated DER");
  return { tag, start: pos, headerLen, len };
}

const children = (b: Uint8Array, t: Tlv): Tlv[] => {
  const out: Tlv[] = [];
  let p = t.start + t.headerLen;
  const end = p + t.len;
  while (p < end) {
    const c = readTlv(b, p);
    out.push(c);
    p = c.start + c.headerLen + c.len;
  }
  return out;
};

const content = (b: Uint8Array, t: Tlv) => b.subarray(t.start + t.headerLen, t.start + t.headerLen + t.len);
const whole = (b: Uint8Array, t: Tlv) => b.subarray(t.start, t.start + t.headerLen + t.len);

const OID_NAMES: Record<string, string> = {
  "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "1.2.840.113549.1.9.1": "E",
};

function oidToString(bytes: Uint8Array): string {
  const parts: number[] = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    v = v * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}

export function pemBodyToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export interface ParsedCsr {
  /** DER of the SubjectPublicKeyInfo */
  spki: Uint8Array;
  /** e.g. "CN=Handle, O=Org" (display only) */
  subject: string;
}

export function parseCsr(csrPem: string): ParsedCsr | null {
  try {
    const der = pemBodyToDer(csrPem);
    const csr = readTlv(der, 0);
    const info = children(der, csr)[0];
    const parts = children(der, info); // version, subject, spki, [attributes]
    const subjectTlv = parts[1];
    const spkiTlv = parts[2];
    const rdns: string[] = [];
    for (const rdn of children(der, subjectTlv)) {
      for (const atv of children(der, rdn)) {
        const [oid, val] = children(der, atv);
        const name = OID_NAMES[oidToString(content(der, oid))] ?? oidToString(content(der, oid));
        rdns.push(`${name}=${new TextDecoder().decode(content(der, val))}`);
      }
    }
    return { spki: whole(der, spkiTlv).slice(), subject: rdns.join(", ") };
  } catch {
    return null;
  }
}

/** "SHA256:<hex>" of the public key (SPKI DER), the same thing for the CSR and for the issued certificate. */
export async function publicKeyFingerprint(spki: Uint8Array): Promise<string> {
  return "SHA256:" + hex(new Uint8Array(await crypto.subtle.digest("SHA-256", spki)));
}

/** "SHA256:<hex>" of a PEM SubjectPublicKeyInfo ("-----BEGIN PUBLIC KEY-----"), or null when it cannot be read. Same format as publicKeyFingerprint. */
export async function csrFingerprintOfPublicKeyPem(pem: string): Promise<string | null> {
  try {
    return await publicKeyFingerprint(pemBodyToDer(pem));
  } catch {
    return null;
  }
}

export async function csrDisplay(csrPem: string): Promise<{ subject: string; fingerprint: string } | null> {
  const p = parseCsr(csrPem);
  return p ? { subject: p.subject || "(empty)", fingerprint: await publicKeyFingerprint(p.spki) } : null;
}
