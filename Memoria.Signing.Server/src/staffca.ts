import { auditStatement, type Actor } from "./audit";
import { publishIssuingCrl, publishStaffCrl } from "./crl";
import type { Env } from "./env";
import { createStaffCa } from "./signer";
import { getRole, isAdminRole } from "./staff";
import { HttpError, nowIso } from "./util";

/**
 * Staff CA lifecycle (4-tier PKI: Root -> Issuing CA -> Staff CA -> Author).
 *   active  --retire (one staffer or admin)-->  retired   offboarding: no new issuance; existing authors stay valid; on NO CRL.
 *   active|retired --two-person abuse revocation--> revoked   on the Issuing CA CRL: every author under it is rejected.
 * The staff CA PRIVATE keys never touch D1: they are sealed in the signing Worker's Durable Object. This module sees public data only.
 */
export interface StaffCaRow {
  serial: string; github_id: string; login_snapshot: string; cert_pem: string; public_key_pem: string; not_before: string; not_after: string;
  status: "active" | "retired" | "revoked"; created_at: string; retired_at: string | null; retired_by_id: string | null; retired_by_login: string | null;
  revoked_at: string | null; revoke_reason: string | null; needs_retirement: number;
}

export interface ProposalRow {
  id: string; staff_ca_serial: string; proposed_by_id: string; proposed_by_login: string; reason: string; affected_certs: number;
  created_at: string; expires_at: string; status: "open" | "confirmed" | "cancelled" | "expired";
  resolved_by_id: string | null; resolved_by_login: string | null; resolved_at: string | null;
}

export const PROPOSAL_TTL_MS = 72 * 3600 * 1000;
const SERIAL_RE = /^[0-9A-Fa-f]{2,40}$/;

export async function getStaffCaRow(env: Env, serial: string): Promise<StaffCaRow | null> {
  if (!SERIAL_RE.test(serial)) return null;
  return (await env.DB.prepare("SELECT * FROM staff_cas WHERE serial = ?1").bind(serial.toUpperCase()).first<StaffCaRow>()) ?? null;
}

/**
 * The approving staffer's ACTIVE staff CA, created lazily on their first approval (issued by the Issuing CA). A second concurrent
 * creation loses to the unique index (one active CA per staffer) and the winner's row is returned.
 */
export async function ensureStaffCa(env: Env, staff: Actor): Promise<StaffCaRow> {
  const active = () => env.DB.prepare("SELECT * FROM staff_cas WHERE github_id = ?1 AND status = 'active'").bind(staff.githubId).first<StaffCaRow>();
  const existing = await active();
  if (existing) return existing;
  const issued = await createStaffCa(env, staff.githubId, staff.login);
  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO staff_cas (serial, github_id, login_snapshot, cert_pem, public_key_pem, not_before, not_after, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8)`,
      ).bind(issued.serial, staff.githubId, staff.login, issued.certPem, issued.publicKeyPem, issued.notBefore, issued.notAfter, nowIso()),
      auditStatement(env, staff, "staff_ca.issue", "staff_ca", issued.serial, `Staff CA for ${staff.login} (#${staff.githubId})`),
    ]);
  } catch (e) {
    const winner = await active();
    if (winner) return winner;
    throw e;
  }
  // Publish the (empty) CRL right away so clients that refresh the CRL index never hit a staff CA whose CRL does not exist yet.
  try {
    await publishStaffCrl(env, issued.serial);
  } catch (e) {
    console.error("could not pre-publish the staff CA CRL (it is generated on first fetch instead):", e instanceof Error ? e.message : "unknown error");
  }
  return (await active())!;
}

/** Offboarding. Allowed for the CA's owner or an admin. The CA can issue nothing new; existing author certificates stay valid. */
export async function retireStaffCa(env: Env, actor: Actor, serial: string): Promise<StaffCaRow> {
  const ca = await getStaffCaRow(env, serial);
  if (!ca) throw new HttpError(404, "Unknown staff CA.");
  const admin = isAdminRole(await getRole(env, actor.githubId));
  if (ca.github_id !== actor.githubId && !admin) throw new HttpError(403, "Only the owner of a staff CA or an admin can retire it.");
  if (ca.status !== "active") throw new HttpError(409, `That staff CA is already ${ca.status}.`);
  const now = nowIso();
  const res = await env.DB.prepare(
    "UPDATE staff_cas SET status = 'retired', retired_at = ?2, retired_by_id = ?3, retired_by_login = ?4, needs_retirement = 0 WHERE serial = ?1 AND status = 'active'",
  ).bind(ca.serial, now, actor.githubId, actor.login).run();
  if (!res.meta.changes) throw new HttpError(409, "That staff CA is no longer active.");
  await auditStatement(env, actor, "staff_ca.retire", "staff_ca", ca.serial, `retired${ca.github_id !== actor.githubId ? ` (owner #${ca.github_id})` : ""}`).run();
  return { ...ca, status: "retired", retired_at: now };
}

export interface AffectedCert { serial: string; cn_handle: string; status: string; github_login: string; developer_id: string }

/** Every author certificate issued under a staff CA (what an abuse revocation would invalidate). */
export async function affectedCerts(env: Env, serial: string): Promise<AffectedCert[]> {
  return (await env.DB.prepare(
    `SELECT c.serial, r.cn_handle, c.status, d.github_login, d.id AS developer_id
       FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id JOIN developers d ON d.id = c.developer_id
      WHERE c.staff_ca_serial = ?1 ORDER BY c.not_before`,
  ).bind(serial.toUpperCase()).all<AffectedCert>()).results;
}

/** Lazily closes proposals past their expiry (audited) so an expired proposal can neither be confirmed nor block a new one. */
async function expireStale(env: Env, serial?: string): Promise<void> {
  const now = nowIso();
  const stale = (await env.DB.prepare(
    "SELECT id, staff_ca_serial FROM staff_ca_revocation_proposals WHERE status = 'open' AND expires_at <= ?1 AND (?2 IS NULL OR staff_ca_serial = ?2)",
  ).bind(now, serial ?? null).all<{ id: string; staff_ca_serial: string }>()).results;
  for (const p of stale) {
    const res = await env.DB.prepare("UPDATE staff_ca_revocation_proposals SET status = 'expired', resolved_at = ?2 WHERE id = ?1 AND status = 'open'").bind(p.id, now).run();
    if (res.meta.changes) {
      await env.DB.prepare("INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note) VALUES (?1, '0', 'system', 'staff_ca.expire_revoke', 'staff_ca', ?2, ?3)")
        .bind(now, p.staff_ca_serial, `proposal ${p.id} expired unconfirmed`).run();
    }
  }
}

/** Step 1 of the two-person rule. The caller must already be staff/admin. */
export async function proposeRevoke(env: Env, actor: Actor, serial: string, reason: unknown): Promise<ProposalRow> {
  const ca = await getStaffCaRow(env, serial);
  if (!ca) throw new HttpError(404, "Unknown staff CA.");
  const why = typeof reason === "string" ? reason.trim().slice(0, 500) : "";
  if (!why) throw new HttpError(400, "A reason is required to propose revoking a staff CA.");
  if (ca.status === "revoked") throw new HttpError(409, "That staff CA is already revoked.");
  await expireStale(env, ca.serial);
  const affected = (await affectedCerts(env, ca.serial)).filter((c) => c.status === "active").length;
  const now = new Date();
  const row: ProposalRow = {
    id: crypto.randomUUID(), staff_ca_serial: ca.serial, proposed_by_id: actor.githubId, proposed_by_login: actor.login, reason: why,
    affected_certs: affected, created_at: now.toISOString(), expires_at: new Date(now.getTime() + PROPOSAL_TTL_MS).toISOString(), status: "open",
    resolved_by_id: null, resolved_by_login: null, resolved_at: null,
  };
  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO staff_ca_revocation_proposals (id, staff_ca_serial, proposed_by_id, proposed_by_login, reason, affected_certs, created_at, expires_at, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open')`,
      ).bind(row.id, row.staff_ca_serial, row.proposed_by_id, row.proposed_by_login, row.reason, row.affected_certs, row.created_at, row.expires_at),
      auditStatement(env, actor, "staff_ca.propose_revoke", "staff_ca", ca.serial, `${affected} active cert(s) affected: ${why}`),
    ]);
  } catch {
    throw new HttpError(409, "There is already an open revocation proposal for that staff CA.");
  }
  return row;
}

async function getProposal(env: Env, id: string): Promise<ProposalRow> {
  const p = await env.DB.prepare("SELECT * FROM staff_ca_revocation_proposals WHERE id = ?1").bind(id).first<ProposalRow>();
  if (!p) throw new HttpError(404, "Unknown proposal.");
  return p;
}

/** Step 2: a DIFFERENT staffer confirms. The proposer can never confirm their own proposal. */
export async function confirmRevoke(env: Env, actor: Actor, proposalId: string): Promise<ProposalRow> {
  const p = await getProposal(env, proposalId);
  if (p.status === "open" && p.expires_at <= nowIso()) {
    await expireStale(env, p.staff_ca_serial);
    throw new HttpError(410, "This proposal expired after 72 hours without confirmation. Start a new one.");
  }
  if (p.status === "expired") throw new HttpError(410, "This proposal expired after 72 hours without confirmation. Start a new one.");
  if (p.status !== "open") throw new HttpError(409, `This proposal is already ${p.status}.`);
  if (p.proposed_by_id === actor.githubId) throw new HttpError(403, "You proposed this revocation, so a second person must confirm it.");
  const ca = await getStaffCaRow(env, p.staff_ca_serial);
  if (!ca || ca.status === "revoked") throw new HttpError(409, "That staff CA is already revoked.");
  const now = nowIso();
  const [first] = await env.DB.batch([
    env.DB.prepare(
      "UPDATE staff_ca_revocation_proposals SET status = 'confirmed', resolved_by_id = ?2, resolved_by_login = ?3, resolved_at = ?4 WHERE id = ?1 AND status = 'open'",
    ).bind(p.id, actor.githubId, actor.login, now),
    env.DB.prepare(
      `UPDATE staff_cas SET status = 'revoked', revoked_at = ?2, revoke_reason = ?3, needs_retirement = 0
        WHERE serial = ?1 AND status <> 'revoked' AND changes() = 1`,
    ).bind(p.staff_ca_serial, now, p.reason),
    env.DB.prepare(
      `INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note)
       SELECT ?1, ?2, ?3, 'staff_ca.confirm_revoke', 'staff_ca', ?4, ?5 WHERE changes() = 1`,
    ).bind(now, actor.githubId, actor.login, p.staff_ca_serial, `proposed by ${p.proposed_by_login} (#${p.proposed_by_id}): ${p.reason}`),
  ]);
  if (!first.meta.changes) throw new HttpError(409, "This proposal was already resolved.");
  // Revoking a staff CA republishes the Issuing CA CRL (it is the document that carries the revocation).
  await publishIssuingCrl(env);
  return { ...p, status: "confirmed", resolved_by_id: actor.githubId, resolved_by_login: actor.login, resolved_at: now };
}

/** The proposer or an admin can withdraw an open proposal. */
export async function cancelProposal(env: Env, actor: Actor, proposalId: string): Promise<ProposalRow> {
  const p = await getProposal(env, proposalId);
  if (p.status !== "open") throw new HttpError(409, `This proposal is already ${p.status}.`);
  const admin = isAdminRole(await getRole(env, actor.githubId));
  if (p.proposed_by_id !== actor.githubId && !admin) throw new HttpError(403, "Only the proposer or an admin can cancel a proposal.");
  const now = nowIso();
  const res = await env.DB.prepare(
    "UPDATE staff_ca_revocation_proposals SET status = 'cancelled', resolved_by_id = ?2, resolved_by_login = ?3, resolved_at = ?4 WHERE id = ?1 AND status = 'open'",
  ).bind(p.id, actor.githubId, actor.login, now).run();
  if (!res.meta.changes) throw new HttpError(409, "This proposal was already resolved.");
  await auditStatement(env, actor, "staff_ca.cancel_revoke", "staff_ca", p.staff_ca_serial, `proposal ${p.id} cancelled`).run();
  return { ...p, status: "cancelled", resolved_by_id: actor.githubId, resolved_by_login: actor.login, resolved_at: now };
}

export async function listStaffCas(env: Env): Promise<(StaffCaRow & { authors: number; active_authors: number })[]> {
  return (await env.DB.prepare(
    `SELECT s.*, (SELECT COUNT(*) FROM certificates c WHERE c.staff_ca_serial = s.serial) AS authors,
            (SELECT COUNT(*) FROM certificates c WHERE c.staff_ca_serial = s.serial AND c.status = 'active') AS active_authors
       FROM staff_cas s ORDER BY s.created_at DESC`,
  ).all<StaffCaRow & { authors: number; active_authors: number }>()).results;
}

export async function listOpenProposals(env: Env): Promise<ProposalRow[]> {
  await expireStale(env);
  return (await env.DB.prepare("SELECT * FROM staff_ca_revocation_proposals WHERE status = 'open' ORDER BY created_at").all<ProposalRow>()).results;
}
