import { auditStatement, type Actor } from "./audit";
import type { Env } from "./env";
import { revokeCerts } from "./revoke";
import { getRole, isStaffRole } from "./staff";
import { HttpError, nowIso } from "./util";

/**
 * Developer block register. Identity is the NUMERIC GitHub id (login is a display snapshot). A verified email address can be blocked too
 * (normalised: trimmed + lower-cased) so a blocked person cannot simply return with a second GitHub account.
 * A block is active while unblocked_at IS NULL AND (expires_at IS NULL OR expires_at > now).
 */
const EMAIL_RE = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$/;

export const normaliseEmail = (e: string) => e.trim().toLowerCase();

export interface BlockedDeveloperRow {
  github_id: string; login_snapshot: string; reason: string; show_reason: number; blocked_by_id: string; blocked_by_login: string; blocked_at: string;
  expires_at: string | null; unblocked_at: string | null; unblocked_by_id: string | null; unblocked_by_login: string | null; certs_revoked: number;
}
export interface BlockedEmailRow {
  email_norm: string; reason: string; show_reason: number; blocked_by_id: string; blocked_by_login: string; blocked_at: string;
  expires_at: string | null; unblocked_at: string | null; unblocked_by_id: string | null; unblocked_by_login: string | null;
}

export const isActive = (r: { unblocked_at: string | null; expires_at: string | null }, now = nowIso()) => !r.unblocked_at && (!r.expires_at || r.expires_at > now);

/** The refusal shown to a blocked developer (the reason only when staff chose to show it). */
function message(r: { reason: string; show_reason: number }, what: string): string {
  return `${what} is blocked from requesting Memoria signing certificates.${r.show_reason ? ` Reason: ${r.reason}` : " Contact the Memoria staff if you think this is a mistake."}`;
}

/** Throws HttpError(403) when the GitHub id, or the (verified or submitted) email, is blocked. */
export async function assertNotBlocked(env: Env, githubId: string, email?: string | null): Promise<void> {
  const now = nowIso();
  const dev = await env.DB.prepare("SELECT * FROM blocked_developers WHERE github_id = ?1").bind(githubId).first<BlockedDeveloperRow>();
  if (dev && isActive(dev, now)) throw new HttpError(403, message(dev, "This GitHub account"));
  if (email) {
    const mail = await env.DB.prepare("SELECT * FROM blocked_emails WHERE email_norm = ?1").bind(normaliseEmail(email)).first<BlockedEmailRow>();
    if (mail && isActive(mail, now)) throw new HttpError(403, message(mail, "This email address"));
  }
}

/** Block check for everything that hangs off an existing request (verify, resend, download). Unknown requests are left to the caller (404). */
export async function assertRequestNotBlocked(env: Env, requestId: string): Promise<void> {
  const r = await env.DB.prepare("SELECT developer_id, email FROM cert_requests WHERE id = ?1").bind(requestId).first<{ developer_id: string; email: string }>();
  if (r) await assertNotBlocked(env, r.developer_id, r.email);
}

export async function isDeveloperBlocked(env: Env, githubId: string): Promise<boolean> {
  const dev = await env.DB.prepare("SELECT * FROM blocked_developers WHERE github_id = ?1").bind(githubId).first<BlockedDeveloperRow>();
  return !!dev && isActive(dev);
}

export interface BlockInput { reason: unknown; showReason?: unknown; expiresAt?: unknown }

function parseInput(i: BlockInput): { reason: string; show: number; expires: string | null } {
  const reason = typeof i.reason === "string" ? i.reason.trim().slice(0, 500) : "";
  if (!reason) throw new HttpError(400, "A reason is required.");
  const show = i.showReason === true || i.showReason === "1" || i.showReason === "on" || i.showReason === "true" ? 1 : 0;
  let expires: string | null = null;
  if (typeof i.expiresAt === "string" && i.expiresAt.trim()) {
    const d = new Date(i.expiresAt.trim().length === 10 ? `${i.expiresAt.trim()}T23:59:59Z` : i.expiresAt.trim());
    if (Number.isNaN(d.getTime())) throw new HttpError(400, "Expiry must be a date (YYYY-MM-DD) or an ISO timestamp.");
    if (d.getTime() <= Date.now()) throw new HttpError(400, "The expiry must be in the future.");
    expires = d.toISOString();
  }
  return { reason, show, expires };
}

export interface ActiveCert { serial: string; cn_handle: string; not_after: string; github_login: string }

/** The author certificates "also revoke their certificates" would revoke (shown before the staffer confirms). */
export async function activeCertsOf(env: Env, githubId: string): Promise<ActiveCert[]> {
  return (await env.DB.prepare(
    `SELECT c.serial, r.cn_handle, c.not_after, d.github_login
       FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id JOIN developers d ON d.id = c.developer_id
      WHERE c.developer_id = ?1 AND c.status = 'active' ORDER BY c.not_before`,
  ).bind(githubId).all<ActiveCert>()).results;
}

export async function blockDeveloper(
  env: Env, actor: Actor, githubId: string, input: BlockInput & { revokeCertificates?: unknown; login?: unknown },
): Promise<{ pendingDenied: number; certsRevoked: number; login: string }> {
  if (!/^[0-9]{1,12}$/.test(githubId)) throw new HttpError(400, "A numeric GitHub id is required.");
  const { reason, show, expires } = parseInput(input);
  if (githubId === actor.githubId) throw new HttpError(409, "You cannot block yourself.");
  if (isStaffRole(await getRole(env, githubId))) throw new HttpError(409, "That user is staff. Change their role on the Users page first.");
  const known = await env.DB.prepare("SELECT github_login FROM developers WHERE id = ?1").bind(githubId).first<{ github_login: string }>();
  const suppliedLogin = typeof input.login === "string" && /^[A-Za-z0-9-]{1,39}$/.test(input.login) ? input.login : null;
  const login = known?.github_login ?? suppliedLogin ?? "(never signed in)";
  const now = nowIso();
  const pending = (await env.DB.prepare("SELECT id FROM cert_requests WHERE developer_id = ?1 AND status = 'pending'").bind(githubId).all<{ id: string }>()).results;
  const revokeAll = input.revokeCertificates === true || input.revokeCertificates === "1" || input.revokeCertificates === "on" || input.revokeCertificates === "true";
  const certs = revokeAll ? await activeCertsOf(env, githubId) : [];

  const stmts: D1PreparedStatement[] = [
    env.DB.prepare(
      `INSERT INTO blocked_developers (github_id, login_snapshot, reason, show_reason, blocked_by_id, blocked_by_login, blocked_at, expires_at, certs_revoked)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
       ON CONFLICT(github_id) DO UPDATE SET login_snapshot = excluded.login_snapshot, reason = excluded.reason, show_reason = excluded.show_reason,
         blocked_by_id = excluded.blocked_by_id, blocked_by_login = excluded.blocked_by_login, blocked_at = excluded.blocked_at, expires_at = excluded.expires_at,
         certs_revoked = excluded.certs_revoked, unblocked_at = NULL, unblocked_by_id = NULL, unblocked_by_login = NULL`,
    ).bind(githubId, login, reason, show, actor.githubId, actor.login, now, expires, certs.length),
    auditStatement(env, actor, "developer.block", "developer", githubId,
      `${login}: ${reason}${expires ? ` (until ${expires})` : ""}; ${pending.length} pending request(s) denied; ${certs.length} certificate(s) revoked`),
  ];
  for (const p of pending) {
    stmts.push(
      env.DB.prepare("UPDATE cert_requests SET status = 'denied', reviewed_by = ?2, reviewed_by_login = ?3, review_reason = ?4, reviewed_at = ?5, updated_at = ?5 WHERE id = ?1 AND status = 'pending'")
        .bind(p.id, actor.githubId, actor.login, `Blocked: ${reason}`, now),
      auditStatement(env, actor, "request.deny", "request", p.id, `Blocked: ${reason}`),
    );
  }
  await env.DB.batch(stmts);
  if (certs.length) await revokeCerts(env, actor, certs.map((c) => c.serial), `unspecified: developer blocked - ${reason}`);
  return { pendingDenied: pending.length, certsRevoked: certs.length, login };
}

export async function blockEmail(env: Env, actor: Actor, rawEmail: string, input: BlockInput): Promise<{ email: string; pendingDenied: number }> {
  const email = normaliseEmail(String(rawEmail ?? ""));
  if (!EMAIL_RE.test(email)) throw new HttpError(400, "A valid email address is required.");
  const { reason, show, expires } = parseInput(input);
  const now = nowIso();
  const pending = (await env.DB.prepare("SELECT id FROM cert_requests WHERE lower(trim(email)) = ?1 AND status = 'pending'").bind(email).all<{ id: string }>()).results;
  const stmts: D1PreparedStatement[] = [
    env.DB.prepare(
      `INSERT INTO blocked_emails (email_norm, reason, show_reason, blocked_by_id, blocked_by_login, blocked_at, expires_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
       ON CONFLICT(email_norm) DO UPDATE SET reason = excluded.reason, show_reason = excluded.show_reason, blocked_by_id = excluded.blocked_by_id,
         blocked_by_login = excluded.blocked_by_login, blocked_at = excluded.blocked_at, expires_at = excluded.expires_at,
         unblocked_at = NULL, unblocked_by_id = NULL, unblocked_by_login = NULL`,
    ).bind(email, reason, show, actor.githubId, actor.login, now, expires),
    auditStatement(env, actor, "email.block", "email", email, `${reason}${expires ? ` (until ${expires})` : ""}; ${pending.length} pending request(s) denied`),
  ];
  for (const p of pending) {
    stmts.push(
      env.DB.prepare("UPDATE cert_requests SET status = 'denied', reviewed_by = ?2, reviewed_by_login = ?3, review_reason = ?4, reviewed_at = ?5, updated_at = ?5 WHERE id = ?1 AND status = 'pending'")
        .bind(p.id, actor.githubId, actor.login, `Blocked: ${reason}`, now),
      auditStatement(env, actor, "request.deny", "request", p.id, `Blocked: ${reason}`),
    );
  }
  await env.DB.batch(stmts);
  return { email, pendingDenied: pending.length };
}

export async function unblockDeveloper(env: Env, actor: Actor, githubId: string): Promise<void> {
  const now = nowIso();
  const [res] = await env.DB.batch([
    env.DB.prepare("UPDATE blocked_developers SET unblocked_at = ?2, unblocked_by_id = ?3, unblocked_by_login = ?4 WHERE github_id = ?1 AND unblocked_at IS NULL").bind(githubId, now, actor.githubId, actor.login),
    env.DB.prepare(
      "INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note) SELECT ?1, ?2, ?3, 'developer.unblock', 'developer', ?4, NULL WHERE changes() = 1",
    ).bind(now, actor.githubId, actor.login, githubId),
  ]);
  if (!res.meta.changes) throw new HttpError(404, "That developer is not blocked.");
}

export async function unblockEmail(env: Env, actor: Actor, rawEmail: string): Promise<void> {
  const email = normaliseEmail(String(rawEmail ?? ""));
  const now = nowIso();
  const [res] = await env.DB.batch([
    env.DB.prepare("UPDATE blocked_emails SET unblocked_at = ?2, unblocked_by_id = ?3, unblocked_by_login = ?4 WHERE email_norm = ?1 AND unblocked_at IS NULL").bind(email, now, actor.githubId, actor.login),
    env.DB.prepare(
      "INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note) SELECT ?1, ?2, ?3, 'email.unblock', 'email', ?4, NULL WHERE changes() = 1",
    ).bind(now, actor.githubId, actor.login, email),
  ]);
  if (!res.meta.changes) throw new HttpError(404, "That email address is not blocked.");
}

export async function listBlocked(env: Env, q: string): Promise<{ developers: BlockedDeveloperRow[]; emails: BlockedEmailRow[] }> {
  const like = `%${q.replace(/[\\%_]/g, (m) => "\\" + m)}%`;
  const developers = (await env.DB.prepare(
    "SELECT * FROM blocked_developers WHERE (?1 = '' OR github_id LIKE ?2 ESCAPE '\\' OR login_snapshot LIKE ?2 ESCAPE '\\') ORDER BY blocked_at DESC LIMIT 200",
  ).bind(q, like).all<BlockedDeveloperRow>()).results;
  const emails = (await env.DB.prepare(
    "SELECT * FROM blocked_emails WHERE (?1 = '' OR email_norm LIKE ?2 ESCAPE '\\') ORDER BY blocked_at DESC LIMIT 200",
  ).bind(q, like).all<BlockedEmailRow>()).results;
  return { developers, emails };
}

export async function activeBlockCount(env: Env): Promise<number> {
  const now = nowIso();
  const r = await env.DB.prepare(
    `SELECT (SELECT COUNT(*) FROM blocked_developers WHERE unblocked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1))
          + (SELECT COUNT(*) FROM blocked_emails WHERE unblocked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)) AS n`,
  ).bind(now).first<{ n: number }>();
  return r?.n ?? 0;
}
