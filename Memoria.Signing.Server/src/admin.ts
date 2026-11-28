import { auditStatement, writeAudit } from "./audit";
import { requireAdmin, requireStaff } from "./auth";
import { assertNotBlocked, blockDeveloper, blockEmail, unblockDeveloper, unblockEmail } from "./blocks";
import { addBlockEntry, reasonCodeOf, removeBlockEntry } from "./crl";
import { revokeCerts } from "./revoke";
import { cancelProposal, confirmRevoke, ensureStaffCa, proposeRevoke, retireStaffCa } from "./staffca";
import { setRole } from "./staff";
import { createEmailSender } from "./email";
import type { Env } from "./env";
import { signCsr } from "./signer";
import { certificateBundle } from "./requests";
import { flashCookie, HttpError, isFormPost, json, nowIso, readBody, safeNext } from "./util";

/** Form posts from the admin UI go back to the page they came from (`next`, whitelisted) with a flash message; API clients get JSON. */
function done(req: Request, body: Record<string, any>, data: unknown, message: string, fallback = "/admin/pending"): Response {
  if (!isFormPost(req)) return json(data);
  return new Response(null, {
    status: 303,
    headers: { location: safeNext(body.next, fallback), "set-cookie": flashCookie("success", message), "cache-control": "no-store" },
  });
}

/** GET /admin/pending (JSON for API clients; browsers get the HTML page from adminweb.tsx) */
export async function adminPending(req: Request, env: Env): Promise<Response> {
  await requireStaff(req, env);
  const pending = (await env.DB.prepare(
    `SELECT r.id, r.cn_handle, r.org, r.email, r.email_verified, r.nexus_handle, r.github_handle, r.discord_handle,
            r.source_sample_ref, r.created_at, d.github_login
       FROM cert_requests r JOIN developers d ON d.id = r.developer_id WHERE r.status = 'pending' ORDER BY r.created_at`,
  ).all<PendingRow>()).results;
  return json({ pending });
}

export interface PendingRow {
  id: string; cn_handle: string; org: string | null; email: string; email_verified: number;
  nexus_handle: string | null; github_handle: string | null; discord_handle: string | null;
  source_sample_ref: string | null; created_at: string; github_login: string;
}
/** POST /admin/:id/approve: issues the author certificate with the APPROVING staffer's own Staff CA (created lazily on their first approval). */
export async function adminApprove(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const row = await env.DB.prepare("SELECT * FROM cert_requests WHERE id = ?1").bind(id).first<any>();
  if (!row) throw new HttpError(404, "Unknown request.");
  if (row.status !== "pending") throw new HttpError(409, `Request is already ${row.status}.`);
  if (!row.email_verified) throw new HttpError(409, "The requester has not verified their email address yet.");
  await assertNotBlocked(env, row.developer_id, row.email);

  const body = await readBody(req);
  const note = String(body.reason ?? "").slice(0, 500);
  const staffCa = await ensureStaffCa(env, staff);
  // The email goes into the (public) certificate ONLY if the developer ticked the opt-in box.
  const issued = await signCsr(env, row.csr_pem, {
    handle: row.cn_handle, org: row.org ?? undefined, email: row.email_in_cert ? row.email : undefined,
    nexus: row.nexus_handle ?? undefined, github: row.github_handle ?? undefined, discord: row.discord_handle ?? undefined,
  }, staffCa.serial);
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO certificates (serial, cert_request_id, developer_id, public_key_pem, not_before, not_after, cert_pem, status, staff_ca_serial)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8)`,
    ).bind(issued.serial, id, row.developer_id, issued.publicKeyPem, issued.notBefore, issued.notAfter, issued.certPem, staffCa.serial),
    env.DB.prepare(
      "UPDATE cert_requests SET status = 'approved', reviewed_by = ?2, reviewed_by_login = ?5, review_reason = ?3, reviewed_at = ?4, updated_at = ?4 WHERE id = ?1 AND status = 'pending'",
    ).bind(id, staff.githubId, note || null, now, staff.login),
    auditStatement(env, staff, "request.approve", "request", id, note ? `serial ${issued.serial} (staff CA ${staffCa.serial}): ${note}` : `serial ${issued.serial} (staff CA ${staffCa.serial})`),
  ]);

  await createEmailSender(env).send({
    to: row.email,
    subject: "Memoria signing: your certificate was approved",
    text: `Your certificate request ${id} was approved (serial ${issued.serial}). Download it from the website, or use the full chain below (certificate, Staff CA, Issuing CA):\n\n${certificateBundle(issued.certPem, staffCa.cert_pem)}`,
  });
  return done(req, body, { id, status: "approved", serial: issued.serial, staffCaSerial: staffCa.serial }, `Request approved; certificate ${issued.serial} issued by your staff CA.`);
}
/** POST /admin/:id/deny */
export async function adminDeny(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const reason = String(body.reason ?? "").slice(0, 500) || "no reason given";
  const now = nowIso();
  const res = await env.DB.prepare(
    "UPDATE cert_requests SET status = 'denied', reviewed_by = ?2, reviewed_by_login = ?5, review_reason = ?3, reviewed_at = ?4, updated_at = ?4 WHERE id = ?1 AND status = 'pending'",
  ).bind(id, staff.githubId, reason, now, staff.login).run();
  if (!res.meta.changes) throw new HttpError(409, "Request not found or not pending.");
  await writeAudit(env, staff, "request.deny", "request", id, reason);
  const row = await env.DB.prepare("SELECT email FROM cert_requests WHERE id = ?1").bind(id).first<{ email: string }>();
  if (row) await createEmailSender(env).send({ to: row.email, subject: "Memoria signing: request denied", text: `Your certificate request ${id} was denied: ${reason}` });
  return done(req, body, { id, status: "denied" }, "Request denied.");
}

/** POST /admin/certificates/:serial/revoke {reason: "<reasonCode>[: free text]"} - republishes ONLY the issuing staff CA's CRL. */
export async function adminRevoke(req: Request, env: Env, serial: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  if (!/^[0-9A-Fa-f]{2,40}$/.test(serial)) throw new HttpError(400, "Bad serial.");
  const body = await readBody(req);
  const reason = String(body.reason ?? "unspecified").slice(0, 500);
  const cert = await env.DB.prepare("SELECT status FROM certificates WHERE serial = ?1").bind(serial.toUpperCase()).first<{ status: string }>();
  if (!cert) throw new HttpError(404, "Unknown certificate.");
  if (cert.status === "revoked") throw new HttpError(409, "Already revoked.");
  await revokeCerts(env, staff, [serial.toUpperCase()], reason);
  return done(req, body, { serial: serial.toUpperCase(), status: "revoked", reasonCode: reasonCodeOf(reason) }, `Certificate ${serial.toUpperCase()} revoked and its staff CA's CRL republished.`);
}
/** POST /admin/blocklist {sha256, reason} */
export async function adminBlockAdd(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  await addBlockEntry(env, String(b.sha256 ?? ""), String(b.reason ?? ""));
  await writeAudit(env, staff, "blocklist.add", "blocklist", String(b.sha256).trim().toLowerCase(), String(b.reason ?? "") || null);
  return done(req, b, { blocked: String(b.sha256).toLowerCase() }, "Hash added to the blocklist and the signed list republished.");
}

/** POST /admin/blocklist/remove {sha256} */
export async function adminBlockRemove(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  await removeBlockEntry(env, String(b.sha256 ?? ""));
  await writeAudit(env, staff, "blocklist.remove", "blocklist", String(b.sha256).trim().toLowerCase(), null);
  return done(req, b, { removed: String(b.sha256).toLowerCase() }, "Hash removed from the blocklist and the signed list republished.");
}

// ---- Staff CA lifecycle (staff / admin) -----------------------------------------------------------------------------------------
/** POST /admin/staff-cas/:serial/retire  (owner of the CA, or an admin). Offboarding: no new issuance, existing authors stay valid. */
export async function adminRetireStaffCa(req: Request, env: Env, serial: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const ca = await retireStaffCa(env, staff, serial);
  return done(req, body, { serial: ca.serial, status: "retired" }, `Staff CA ${ca.serial} retired. It can issue nothing new; existing certificates stay valid.`);
}

/** POST /admin/staff-cas/:serial/propose-revoke {reason}: step 1 of the two-person rule. */
export async function adminProposeRevoke(req: Request, env: Env, serial: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const p = await proposeRevoke(env, staff, serial, body.reason);
  return done(req, body, { proposalId: p.id, status: p.status, expiresAt: p.expires_at, affectedCerts: p.affected_certs },
    "Revocation proposed. A second staff member must confirm it within 72 hours.", `/admin/staff-cas/${p.staff_ca_serial}`);
}

/** POST /admin/staff-cas/proposals/:id/confirm: step 2, by a DIFFERENT staff member. */
export async function adminConfirmRevoke(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const p = await confirmRevoke(env, staff, id);
  return done(req, body, { proposalId: p.id, status: p.status, staffCaSerial: p.staff_ca_serial }, `Staff CA ${p.staff_ca_serial} revoked. Every certificate under it is now refused once CRLs refresh.`);
}

/** POST /admin/staff-cas/proposals/:id/cancel */
export async function adminCancelProposal(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const p = await cancelProposal(env, staff, id);
  return done(req, body, { proposalId: p.id, status: p.status }, "Revocation proposal cancelled.");
}

// ---- Roles (admin only) ---------------------------------------------------------------------------------------------------------
/** POST /admin/users/:id/role {role} */
export async function adminSetRole(req: Request, env: Env, id: string): Promise<Response> {
  const admin = await requireAdmin(req, env);
  const body = await readBody(req);
  const r = await setRole(env, admin, id, body.role);
  const extra = r.markedForRetirement ? " Their Staff CA is marked for retirement (it was NOT revoked): retire it on the Staff CAs page." : "";
  return done(req, body, { id: r.targetId, oldRole: r.oldRole, newRole: r.newRole, markedForRetirement: r.markedForRetirement }, `${r.targetLogin} is now ${r.newRole} (was ${r.oldRole}).${extra}`);
}

// ---- Developer block register (staff / admin) -----------------------------------------------------------------------------------
/** POST /admin/blocked/developer {github_id, reason, show_reason?, expires_at?, revoke_certs?} */
export async function adminBlockDeveloper(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  const r = await blockDeveloper(env, staff, String(b.github_id ?? "").trim(), {
    reason: b.reason, showReason: b.show_reason, expiresAt: b.expires_at, revokeCertificates: b.revoke_certs, login: b.login,
  });
  return done(req, b, { blocked: String(b.github_id).trim(), pendingDenied: r.pendingDenied, certsRevoked: r.certsRevoked },
    `${r.login} blocked. ${r.pendingDenied} pending request(s) denied, ${r.certsRevoked} certificate(s) revoked.`);
}

/** POST /admin/blocked/developer/unblock {github_id} */
export async function adminUnblockDeveloper(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  await unblockDeveloper(env, staff, String(b.github_id ?? "").trim());
  return done(req, b, { unblocked: String(b.github_id).trim() }, "Developer unblocked.");
}

/** POST /admin/blocked/email {email, reason, show_reason?, expires_at?} */
export async function adminBlockEmail(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  const r = await blockEmail(env, staff, String(b.email ?? ""), { reason: b.reason, showReason: b.show_reason, expiresAt: b.expires_at });
  return done(req, b, { blocked: r.email, pendingDenied: r.pendingDenied }, `${r.email} blocked. ${r.pendingDenied} pending request(s) denied.`);
}

/** POST /admin/blocked/email/unblock {email} */
export async function adminUnblockEmail(req: Request, env: Env): Promise<Response> {
  const staff = await requireStaff(req, env);
  const b = await readBody(req);
  await unblockEmail(env, staff, String(b.email ?? ""));
  return done(req, b, { unblocked: String(b.email).trim().toLowerCase() }, "Email address unblocked.");
}