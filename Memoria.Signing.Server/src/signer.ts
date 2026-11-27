import type { Env } from "./env";
import { HttpError } from "./util";

/** Thin client for the container-internal signing routes. Everything goes through the SigningContainer DO. */
async function call<T>(env: Env, path: string, body: unknown): Promise<T> {
  const stub = env.SIGNING.getByName("issuing-ca-1");
  const res = await stub.fetch(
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
  cn: string;
  org?: string;
  email?: string;
  nexus?: string;
  github?: string;
  discord?: string;
}

export const validateCsr = (env: Env, csrPem: string) =>
  call<{ publicKeyPem: string }>(env, "/internal/validate-csr", { csrPem });

export const signCsr = (env: Env, csrPem: string, subject: SubjectFields) =>
  call<{ serial: string; certPem: string; notBefore: string; notAfter: string; publicKeyPem: string }>(env, "/internal/sign-csr", { csrPem, subject });

export interface CrlEntry {
  serial: string;
  revokedAt: string;
  reason: string;
}

export const generateCrl = (env: Env, revoked: CrlEntry[], crlNumber: number, days: number) =>
  call<{ crlPem: string }>(env, "/internal/generate-crl", { revoked, crlNumber, days });

export const signBlob = (env: Env, data: string) =>
  call<{ signatureB64: string }>(env, "/internal/sign-blob", { dataB64: utf8ToBase64(data) });

function utf8ToBase64(s: string): string {
  let bin = "";
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin);
}
