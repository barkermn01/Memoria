import { issuingCertPem } from "memoria-pki";
import { requireSession } from "./auth";
import { assertNotBlocked, assertRequestNotBlocked } from "./blocks";
import { csrFingerprintOfPublicKeyPem, parseCsr, publicKeyFingerprint } from "./csr";
import type { Env } from "./env";
import { createEmailSender } from "./email";
import { validateCsr } from "./signer";
import { verifyTurnstile } from "./turnstile";
import { HttpError, json, nowIso, readBody, sha256Hex, text, timingSafeEqual } from "./util";

const NAME_RE = /^[\p{L}\p{N} ._'\-]{1,64}$/u;
const EMAIL_RE = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$/;
const CODE_TTL = 15 * 60;
const MAX_ATTEMPTS = 5;

function optName(label: string, v: unknown): string | null {
  if (v === undefined || v === null || v === "") return null;
  if (typeof v !== "string" || !NAME_RE.test(v)) throw new HttpError(400, `${label} contains unsupported characters or is too long.`);
  return v;
}

export const MAX_SAMPLE_BYTES = 5 * 1024 * 1024;
/** "Memoria Developer Certificate for " is 34 characters and an X.509 CN is at most 64, so the public handle is limited to 30. */
export const MAX_HANDLE = 30;

export interface RequestFields {
  csrPem: string;
  handle: string;
  org: string | null;
  email: string;
  nexus: string | null;
  github: string | null;
  discord: string | null;
  /** Opt-in: put the (verified) email address in the public certificate subject. Default false. */
  emailInCert: boolean;
}

/** Validates the request fields. Returns every problem keyed by field (insertion order = the order the JSON API reports them). */
export function parseRequestFields(b: Record<string, unknown>): { values: RequestFields | null; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const name = (key: string, label = key, required = false): string | null => {
    try {
      const v = optName(label, typeof b[key] === "string" ? (b[key] as string).trim() : b[key]);
      if (required && !v) errors[key] = `${label} is required.`;
      return v;
    } catch (e) {
      errors[key] = (e as HttpError).message;
      return null;
    }
  };
  const handle = name("handle", "handle", true);
  if (handle && [...handle].length > MAX_HANDLE) errors.handle = `The handle can be at most ${MAX_HANDLE} characters (it is part of the certificate name).`;
  const org = name("org");
  const nexus = name("nexus");
  const github = name("github");
  const discord = name("discord");
  const email = typeof b.email === "string" ? b.email.trim() : "";
  if (!EMAIL_RE.test(email)) errors.email = "A valid email is required.";
  if (typeof b.csrPem !== "string" || !b.csrPem.trim()) errors.csrPem = "csrPem is required.";
  if (Object.keys(errors).length) return { values: null, errors };
  const emailInCert = b.emailInCert === true || b.emailInCert === "1" || b.emailInCert === "on" || b.emailInCert === "true";
  return { values: { csrPem: b.csrPem as string, handle: handle!, org, email, nexus, github, discord, emailInCert }, errors };
}

export interface SampleUpload {
  name: string;
  bytes: ArrayBuffer;
}

export const sanitiseFileName = (name: string) => name.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 100) || "sample.bin";

/**
 * Shared by POST /csr (JSON) and the developer web form: container proof-of-possession check, optional R2 source sample, insert, email code.
 * `sampleRef` is the free-text JSON-API reference; a real upload replaces it with `r2:<key>`.
 */
export async function createRequest(env: Env, session: { githubId: string }, v: RequestFields, sampleRef: string | null, sample?: SampleUpload): Promise<string> {
  // Blocked GitHub ids and blocked (normalised) email addresses cannot submit anything.
  await assertNotBlocked(env, session.githubId, v.email);
  // The container checks proof of possession and that the key is ECDSA P-256 (private key never leaves the developer).
  await validateCsr(env, v.csrPem);
  await assertKeyNotCompromised(env, v.csrPem);

  const id = crypto.randomUUID();
  const now = nowIso();
  let ref = sampleRef;
  let key: string | null = null;
  if (sample) {
    key = `samples/${id}/${sanitiseFileName(sample.name)}`;
    await env.SAMPLES.put(key, sample.bytes, { httpMetadata: { contentType: "application/octet-stream" } });
    ref = `r2:${key}`;
  }
  try {
    await env.DB.prepare(
      `INSERT INTO cert_requests (id, developer_id, csr_pem, cn_handle, org, email, email_verified, nexus_handle, github_handle,
         discord_handle, source_sample_ref, status, created_at, updated_at, email_in_cert)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, 'pending', ?11, ?11, ?12)`,
    ).bind(id, session.githubId, v.csrPem, v.handle, v.org, v.email, v.nexus, v.github, v.discord, ref, now, v.emailInCert ? 1 : 0).run();
  } catch (e) {
    if (key) await env.SAMPLES.delete(key).catch(() => {});
    throw e;
  }
  await sendCode(env, id, v.email);
  return id;
}

/** A key that was revoked as compromised must never be certified again: the developer has to create a NEW key (`csr --new-key`). */
async function assertKeyNotCompromised(env: Env, csrPem: string): Promise<void> {
  const csr = parseCsr(csrPem);
  if (!csr) return;
  const fp = await publicKeyFingerprint(csr.spki);
  const rows = (await env.DB.prepare(
    `SELECT c.public_key_pem FROM certificates c JOIN revocations v ON v.serial = c.serial WHERE v.reason LIKE 'keyCompromise%'`,
  ).all<{ public_key_pem: string }>()).results;
  for (const r of rows) {
    if ((await csrFingerprintOfPublicKeyPem(r.public_key_pem)) === fp)
      throw new HttpError(409, "This key was revoked as compromised and can never be certified again. Create a NEW key with `csr --new-key` and submit the new CSR.");
  }
}

/** POST /csr  (GitHub session + Turnstile) */
export async function submitCsr(req: Request, env: Env): Promise<Response> {
  const session = await requireSession(req, env);
  const b = await readBody(req);
  await verifyTurnstile(env, b.turnstileToken, req.headers.get("cf-connecting-ip"));

  const { values, errors } = parseRequestFields(b);
  if (!values) throw new HttpError(400, Object.values(errors)[0]);
  const sample = typeof b.sourceSampleRef === "string" ? b.sourceSampleRef.slice(0, 200) : null;
  const id = await createRequest(env, session, values, sample);
  return json({ id, status: "pending", emailVerified: false }, 201);
}
export async function sendCode(env: Env, id: string, email: string): Promise<void> {
  const code = String(new Uint32Array(crypto.getRandomValues(new Uint32Array(1)))[0] % 1_000_000).padStart(6, "0");
  await env.KV.put(`emailcode:${id}`, JSON.stringify({ hash: await sha256Hex(`${id}:${code}`), attempts: 0 }), { expirationTtl: CODE_TTL });
  await createEmailSender(env).send({
    to: email,
    subject: "Memoria signing: verify your email",
    text: `Your Memoria certificate request verification code is ${code}. It expires in 15 minutes.`,
  });
}

/** Checks the 6-digit email code (shared by the JSON route and the web form). Throws HttpError on any failure. */
export async function verifyCode(env: Env, id: string, rawCode: unknown): Promise<void> {
  const code = typeof rawCode === "string" ? rawCode.trim() : "";
  if (!/^[0-9]{6}$/.test(code)) throw new HttpError(400, "A 6-digit code is required.");
  const row = await env.DB.prepare("SELECT id, email_verified FROM cert_requests WHERE id = ?1").bind(id).first<{ id: string; email_verified: number }>();
  if (!row) throw new HttpError(404, "Unknown request.");
  await assertRequestNotBlocked(env, id);
  if (row.email_verified) return;

  const raw = await env.KV.get(`emailcode:${id}`);
  if (!raw) throw new HttpError(410, "Code expired or not issued.");
  const state = JSON.parse(raw) as { hash: string; attempts: number };
  if (state.attempts >= MAX_ATTEMPTS) {
    await env.KV.delete(`emailcode:${id}`);
    throw new HttpError(429, "Too many attempts.");
  }
  if (!timingSafeEqual(state.hash, await sha256Hex(`${id}:${code}`))) {
    state.attempts++;
    await env.KV.put(`emailcode:${id}`, JSON.stringify(state), { expirationTtl: CODE_TTL });
    throw new HttpError(400, "Incorrect code.");
  }
  await env.KV.delete(`emailcode:${id}`);
  await env.DB.prepare("UPDATE cert_requests SET email_verified = 1, updated_at = ?2 WHERE id = ?1").bind(id, nowIso()).run();
}

/** POST /csr/:id/verify-email */
export async function verifyEmail(req: Request, env: Env, id: string): Promise<Response> {
  const b = await readBody(req);
  await verifyCode(env, id, b.code);
  return json({ emailVerified: true });
}

/** Full chain, leaf first: Author certificate, Staff CA certificate, Issuing CA certificate (the Root is embedded in clients, never shipped). */
export const certificateBundle = (certPem: string, staffCaPem: string) => certPem.trim() + "\n" + staffCaPem.trim() + "\n" + issuingCertPem.trim() + "\n";
/** GET /csr/:id/status  (the unguessable request id is the capability) */
export async function requestStatus(env: Env, id: string): Promise<Response> {
  const row = await env.DB.prepare("SELECT status, email_verified, review_reason FROM cert_requests WHERE id = ?1")
    .bind(id).first<{ status: string; email_verified: number; review_reason: string | null }>();
  if (!row) throw new HttpError(404, "Unknown request.");
  return json({ id, status: row.status, emailVerified: !!row.email_verified, reviewReason: row.status === "pending" ? null : row.review_reason });
}

/** GET /csr/:id/certificate -> PEM bundle: Author certificate, Staff CA certificate, Issuing CA certificate. */
export async function requestCertificate(env: Env, id: string): Promise<Response> {
  await assertRequestNotBlocked(env, id);
  const row = await env.DB.prepare(
    `SELECT c.cert_pem, s.cert_pem AS staff_pem FROM certificates c LEFT JOIN staff_cas s ON s.serial = c.staff_ca_serial
      WHERE c.cert_request_id = ?1 AND c.status = 'active' ORDER BY c.not_before DESC LIMIT 1`,
  ).bind(id).first<{ cert_pem: string; staff_pem: string | null }>();
  if (!row?.staff_pem) throw new HttpError(404, "No certificate has been issued for this request.");
  return text(certificateBundle(row.cert_pem, row.staff_pem), 200, "application/x-pem-file");
}