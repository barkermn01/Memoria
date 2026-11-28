/** Minimal DER builder for a PKCS#7 / CMS "certs-only" SignedData (.p7b): what the Windows certificate viewer opens to show a whole chain. */
const lenBytes = (n: number): number[] => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff]);

function tlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const head = [tag, ...lenBytes(len)];
  const out = new Uint8Array(head.length + len);
  out.set(head, 0);
  let off = head.length;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// 1.2.840.113549.1.7.2 (signedData) and 1.2.840.113549.1.7.1 (data)
const OID_SIGNED_DATA = Uint8Array.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
const OID_DATA = Uint8Array.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);

/**
 * ContentInfo { signedData, [0] SignedData { version 1, digestAlgorithms {}, contentInfo { data }, [0] certificates, signerInfos {} } }
 * `certsDer` are complete DER certificates (author first, Root last by convention; order is not significant to Windows).
 */
export function buildP7b(certsDer: Uint8Array[]): Uint8Array {
  const signedData = tlv(
    0x30,
    tlv(0x02, Uint8Array.from([1])),
    tlv(0x31),
    tlv(0x30, OID_DATA),
    tlv(0xa0, ...certsDer),
    tlv(0x31),
  );
  return tlv(0x30, OID_SIGNED_DATA, tlv(0xa0, signedData));
}
