import issuingCertPem from "../pki/issuing.crt.pem";
import { requireSession } from "./auth";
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

/** POST /csr  (GitHub session + Turnstile) */
export async function submitCsr(req: Request, env: Env): Promise<Response> {
  const session = await requireSession(req, env);
  const b = await readBody(req);
  await verifyTurnstile(env, b.turnstileToken, req.headers.get("cf-connecting-ip"));

  const handle = optName("handle", b.handle);
  if (!handle) throw new HttpError(400, "handle is required.");
  const org = optName("org", b.org);
  const nexus = optName("nexus", b.nexus);
  const github = optName("github", b.github);
  const discord = optName("discord", b.discord);
  if (typeof b.email !== "string" || !EMAIL_RE.test(b.email)) throw new HttpError(400, "A valid email is required.");
  const sample = typeof b.sourceSampleRef === "string" ? b.sourceSampleRef.slice(0, 200) : null;
  if (typeof b.csrPem !== "string") throw new HttpError(400, "csrPem is required.");

  // The container checks proof of possession and that the key is ECDSA P-256 (private key never leaves the developer).
  await validateCsr(env, b.csrPem);

  const id = crypto.randomUUID();
  const now = nowIso();
  await env.DB.prepare(
    `INSERT INTO cert_requests (id, developer_id, csr_pem, cn_handle, org, email, email_verified, nexus_handle, github_handle,
       discord_handle, source_sample_ref, status, created_at, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, 'pending', ?11, ?11)`,
  ).bind(id, session.githubId, b.csrPem, handle, org, b.email, nexus, github, discord, sample, now).run();

  await sendCode(env, id, b.email);
  return json({ id, status: "pending", emailVerified: false }, 201);
}

async function sendCode(env: Env, id: string, email: string): Promise<void> {
  const code = String(new Uint32Array(crypto.getRandomValues(new Uint32Array(1)))[0] % 1_000_000).padStart(6, "0");
  await env.KV.put(`emailcode:${id}`, JSON.stringify({ hash: await sha256Hex(`${id}:${code}`), attempts: 0 }), { expirationTtl: CODE_TTL });
  await createEmailSender(env).send({
    to: email,
    subject: "Memoria signing: verify your email",
    text: `Your Memoria certificate request verification code is ${code}. It expires in 15 minutes.`,
  });
}

/** POST /csr/:id/verify-email */
export async function verifyEmail(req: Request, env: Env, id: string): Promise<Response> {
  const b = await readBody(req);
  const code = typeof b.code === "string" ? b.code.trim() : "";
  if (!/^[0-9]{6}$/.test(code)) throw new HttpError(400, "A 6-digit code is required.");
  const row = await env.DB.prepare("SELECT id, email_verified FROM cert_requests WHERE id = ?1").bind(id).first<{ id: string; email_verified: number }>();
  if (!row) throw new HttpError(404, "Unknown request.");
  if (row.email_verified) return json({ emailVerified: true });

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
  return json({ emailVerified: true });
}

/** GET /csr/:id/status  (the unguessable request id is the capability) */
export async function requestStatus(env: Env, id: string): Promise<Response> {
  const row = await env.DB.prepare("SELECT status, email_verified, review_reason FROM cert_requests WHERE id = ?1")
    .bind(id).first<{ status: string; email_verified: number; review_reason: string | null }>();
  if (!row) throw new HttpError(404, "Unknown request.");
  return json({ id, status: row.status, emailVerified: !!row.email_verified, reviewReason: row.status === "pending" ? null : row.review_reason });
}

/** GET /csr/:id/certificate -> PEM bundle: Author certificate, then the Issuing CA certificate. */
export async function requestCertificate(env: Env, id: string): Promise<Response> {
  const row = await env.DB.prepare(
    `SELECT c.cert_pem FROM certificates c WHERE c.cert_request_id = ?1 AND c.status = 'active' ORDER BY c.not_before DESC LIMIT 1`,
  ).bind(id).first<{ cert_pem: string }>();
  if (!row) throw new HttpError(404, "No certificate has been issued for this request.");
  return text(row.cert_pem.trim() + "\n" + issuingCertPem.trim() + "\n", 200, "application/x-pem-file");
}
