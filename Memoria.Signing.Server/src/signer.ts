import type { Env } from "./env";
import { HttpError } from "./util";

/** Thin client for the internal signing Worker (service binding SIGNER). This Worker never sees the CA key. */
async function call<T>(env: Env, path: string, body: unknown): Promise<T> {
  const res = await env.SIGNER.fetch(
    new Request(`http://container${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
  );
  const data = (await res.json().catch(() => ({}))) as any;
  if (!res.ok) throw new HttpError(res.status === 400 || res.status === 422 ? res.status : 502, `signing service: ${data?.error ?? res.status}`);
  return data as T;
}

export interface SubjectFields {
  /** The developer's public pseudonym. The container builds CN = "Memoria Developer Certificate for <handle>" (max 30 chars). */
  handle: string;
  org?: string;
  /** Present ONLY when the developer opted in to having their email in the (public) certificate. */
  email?: string;
  nexus?: string;
  github?: string;
  discord?: string;
}

export const validateCsr = (env: Env, csrPem: string) =>
  call<{ publicKeyPem: string }>(env, "/internal/validate-csr", { csrPem });

export interface IssuedCert { serial: string; certPem: string; notBefore: string; notAfter: string; publicKeyPem: string }

/** Creates a staff CA under the Issuing CA. Its private key is generated and sealed on the signing side and never returned here. */
export const createStaffCa = (env: Env, githubId: string, login: string) =>
  call<IssuedCert>(env, "/internal/create-staff-ca", { githubId, login });

/** Signs an author certificate with the staff CA identified by `staffCaSerial` (the signing side loads that CA's key itself). */
export const signCsr = (env: Env, csrPem: string, subject: SubjectFields, staffCaSerial: string) =>
  call<IssuedCert>(env, "/internal/sign-csr", { csrPem, subject, staffCaSerial });

export interface CrlEntry {
  serial: string;
  revokedAt: string;
  reason: string;
}

/** issuer "issuing": the Issuing CA CRL (revoked staff CAs). issuer "staff": that staff CA's CRL (revoked authors). */
export const generateCrl = (env: Env, issuer: "issuing" | "staff", staffCaSerial: string | null, revoked: CrlEntry[], crlNumber: number, days: number) =>
  call<{ crlPem: string }>(env, "/internal/generate-crl", { issuer, ...(staffCaSerial ? { staffCaSerial } : {}), revoked, crlNumber, days });
export const signBlob = (env: Env, data: string) =>
  call<{ signatureB64: string }>(env, "/internal/sign-blob", { dataB64: utf8ToBase64(data) });

function utf8ToBase64(s: string): string {
  let bin = "";
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin);
}
