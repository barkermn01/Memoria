import { auditStatement, type Actor, type AuditAction } from "./audit";
import { publishStaffCrl } from "./crl";
import type { Env } from "./env";
import { HttpError, nowIso } from "./util";

export interface RevokeResult { revoked: string[]; republishedStaffCas: string[] }

/**
 * Revokes author certificates: revocation rows + status + audit rows in one batch, then republishes the CRL of EACH affected staff CA
 * (and only those). Used by staff revocation, the developer block register (optional cascade) and developer self-revocation.
 * `reason` is "<reasonCode>[: free text]" (only the code reaches the CRL). Already-revoked serials are skipped.
 */
export async function revokeCerts(
  env: Env, actor: Actor, serials: string[], reason: string, action: AuditAction = "certificate.revoke",
): Promise<RevokeResult> {
  if (!serials.length) return { revoked: [], republishedStaffCas: [] };
  const certs: { serial: string; staff_ca_serial: string | null; status: string }[] = [];
  for (const s of serials) {
    const c = await env.DB.prepare("SELECT serial, staff_ca_serial, status FROM certificates WHERE serial = ?1").bind(s.toUpperCase()).first<{ serial: string; staff_ca_serial: string | null; status: string }>();
    if (!c) throw new HttpError(404, "Unknown certificate.");
    if (c.status === "active") certs.push(c);
  }
  // Certificates without a staff CA predate the 4-tier PKI and have no CRL that could carry the revocation.
  if (certs.some((c) => !c.staff_ca_serial)) throw new HttpError(409, "That certificate was issued before staff CAs existed and cannot be revoked in this PKI.");
  const now = nowIso();
  const stmts: D1PreparedStatement[] = [];
  for (const c of certs) {
    stmts.push(
      env.DB.prepare("INSERT INTO revocations (serial, reason, revoked_by, revoked_by_login, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5)").bind(c.serial, reason, actor.githubId, actor.login, now),
      env.DB.prepare("UPDATE certificates SET status = 'revoked' WHERE serial = ?1").bind(c.serial),
      auditStatement(env, actor, action, "certificate", c.serial, reason),
    );
  }
  if (stmts.length) await env.DB.batch(stmts);
  const staffCas = [...new Set(certs.map((c) => c.staff_ca_serial!))];
  for (const serial of staffCas) await publishStaffCrl(env, serial);
  return { revoked: certs.map((c) => c.serial), republishedStaffCas: staffCas };
}
