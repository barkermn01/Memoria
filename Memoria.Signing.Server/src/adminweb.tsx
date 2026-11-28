import { Hono } from "hono";
import type { Context, MiddlewareHandler } from "hono";
import type { AppEnv } from "./app";
import { adminPending } from "./admin";
import type { AuditRow } from "./audit";
import { isAdmin, isStaff, notStaffResponse } from "./auth";
import { activeBlockCount, activeCertsOf, isActive, listBlocked, type BlockedDeveloperRow } from "./blocks";
import { getBlocklistEntries, REVOCATION_REASONS } from "./crl";
import { affectedCerts, getStaffCaRow, listOpenProposals, listStaffCas, type ProposalRow } from "./staffca";
import { getRole, isStaffRole } from "./staff";
import { csrDisplay } from "./csr";
import {
  AuditPage, BlocklistPage, CertificatesPage, DashboardPage, PendingPage, RequestDetailPage, RequestsPage,
  type AdminCertRow, type AdminRequestDetail, type Counts, type ReqRow,
} from "./ui/admin";
import { BlockedPage, BlockPreviewPage, DeveloperAdminPage, ProposeRevokePage, StaffCaDetailPage, StaffCasPage, UsersPage, type DeveloperCertRow, type DeveloperRequestRow, type UserRow } from "./ui/governance";
import { errorResponse } from "./ui/errors";
import { view } from "./ui/view";
import { nowIso } from "./util";
import { HttpError, wantsHtml } from "./util";

/** Staff web pages (GET only). The state-changing POST /admin/* endpoints live in admin.ts and do their own requireStaff checks. */
export const adminWeb = new Hono<AppEnv>();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NAV = { section: "admin" } as const;
const REQUEST_STATUSES = ["pending", "approved", "denied"];
const CERT_STATUSES = ["active", "revoked"];

/** Sign-in redirect for browsers, JSON 401/403 for API clients, HTML 403 (with login + numeric id) for signed-in non-staff. The role is read from D1. */
async function guard(c: Context<AppEnv>, needAdmin = false): Promise<Response | null> {
  const session = c.get("session");
  if (!session) {
    if (wantsHtml(c.req.raw)) return new Response(null, { status: 302, headers: { location: "/auth/github/login?mode=admin" } });
    throw new HttpError(401, "Login required (GitHub).");
  }
  if (!(await isStaff(c.env, session.githubId))) {
    if (wantsHtml(c.req.raw)) return notStaffResponse(session.login, session.githubId, true);
    throw new HttpError(403, "Staff role required.");
  }
  if (needAdmin && !(await isAdmin(c.env, session.githubId))) {
    if (wantsHtml(c.req.raw)) return errorResponse(403, "Only admins can manage users and roles.", c.get("user"));
    throw new HttpError(403, "Admin role required.");
  }
  return null;
}
const staffOnly: MiddlewareHandler<AppEnv> = async (c, next) => {
  const denied = await guard(c);
  if (denied) return denied;
  await next();
};
const adminOnly: MiddlewareHandler<AppEnv> = async (c, next) => {
  const denied = await guard(c, true);
  if (denied) return denied;
  await next();
};
const me = (c: Context<AppEnv>) => ({ githubId: c.get("session")!.githubId, admin: !!c.get("user")?.admin });
const escapeLike = (s: string) => s.replace(/[\\%_]/g, (m) => "\\" + m);

async function recentAudit(c: Context<AppEnv>, limit: number): Promise<AuditRow[]> {
  return (await c.env.DB.prepare("SELECT id, at, actor_id, actor_login, action, target_type, target_id, note FROM audit_log ORDER BY at DESC, id DESC LIMIT ?1")
    .bind(limit).all<AuditRow>()).results;
}

adminWeb.get("/", staffOnly, async (c) => {
  const counts = await c.env.DB.prepare(
    `SELECT
       (SELECT COUNT(*) FROM cert_requests WHERE status = 'pending') AS pending,
       (SELECT COUNT(*) FROM cert_requests WHERE status = 'approved') AS approved,
       (SELECT COUNT(*) FROM cert_requests WHERE status = 'denied') AS denied,
       (SELECT COUNT(*) FROM certificates WHERE status = 'active') AS active,
       (SELECT COUNT(*) FROM certificates WHERE status = 'revoked') AS revoked,
       (SELECT COUNT(*) FROM cert_requests WHERE status = 'pending' AND email_verified = 0) AS unverified,
       (SELECT COUNT(*) FROM staff_cas WHERE status = 'active') AS staffCas`,
  ).first<Omit<Counts, "blocklist" | "blocked">>();
  const blocklist = (await getBlocklistEntries(c.env)).length;
  return view(c, { title: "Staff dashboard", active: "/admin", ...NAV },
    <DashboardPage counts={{ pending: 0, approved: 0, denied: 0, active: 0, revoked: 0, unverified: 0, staffCas: 0, ...counts, blocklist, blocked: await activeBlockCount(c.env) }} recent={await recentAudit(c, 10)} />);
});

const REQUEST_SELECT = `SELECT r.id, r.cn_handle, r.email, r.email_verified, r.status, r.created_at, d.github_login,
        (r.source_sample_ref IS NOT NULL) AS has_sample
   FROM cert_requests r JOIN developers d ON d.id = r.developer_id`;

// Browsers get the HTML page; API clients keep the original JSON {pending}.
adminWeb.get("/pending", async (c) => {
  if (!wantsHtml(c.req.raw)) return adminPending(c.req.raw, c.env);
  const denied = await guard(c);
  if (denied) return denied;
  const rows = (await c.env.DB.prepare(`${REQUEST_SELECT} WHERE r.status = 'pending' ORDER BY r.created_at`).all<ReqRow>()).results;
  return view(c, { title: "Pending requests", active: "/admin/pending", ...NAV }, <PendingPage rows={rows} />);
});

adminWeb.get("/requests", staffOnly, async (c) => {
  const status = REQUEST_STATUSES.includes(c.req.query("status") ?? "") ? c.req.query("status")! : "";
  const q = (c.req.query("q") ?? "").trim().slice(0, 64);
  const rows = (await c.env.DB.prepare(
    `${REQUEST_SELECT}
      WHERE (?1 = '' OR r.status = ?1) AND (?2 = '' OR r.cn_handle LIKE ?3 ESCAPE '\\' OR d.github_login LIKE ?3 ESCAPE '\\')
      ORDER BY r.created_at DESC LIMIT 200`,
  ).bind(status, q, `%${escapeLike(q)}%`).all<ReqRow>()).results;
  return view(c, { title: "All requests", active: "/admin/requests", ...NAV }, <RequestsPage rows={rows} status={status} q={q} />);
});

adminWeb.get("/requests/:id", staffOnly, async (c) => {
  const id = c.req.param("id");
  if (!UUID_RE.test(id)) throw new HttpError(404, "Not found.");
  const row = await c.env.DB.prepare(
    `SELECT r.id, r.cn_handle, r.org, r.email, r.email_verified, r.nexus_handle, r.github_handle, r.discord_handle, r.email_in_cert, r.source_sample_ref,
            r.status, r.review_reason, r.reviewed_by, r.reviewed_by_login, r.created_at, r.reviewed_at, r.csr_pem, r.developer_id, d.github_login
       FROM cert_requests r JOIN developers d ON d.id = r.developer_id WHERE r.id = ?1`,
  ).bind(id).first<AdminRequestDetail & { csr_pem: string }>();
  if (!row) throw new HttpError(404, "Request not found.");
  const csr = await csrDisplay(row.csr_pem);
  const history = (await c.env.DB.prepare(
    "SELECT id, at, actor_id, actor_login, action, target_type, target_id, note FROM audit_log WHERE target_type = 'request' AND target_id = ?1 ORDER BY at, id",
  ).bind(id).all<AuditRow>()).results;
  return view(c, { title: `Request ${row.cn_handle}`, active: "/admin/requests", ...NAV },
    <RequestDetailPage r={row} subject={csr?.subject ?? null} fingerprint={csr?.fingerprint ?? null} history={history} next={`/admin/requests/${id}`} />);
});

/** Staff-only source sample download. Never public: always an attachment, never rendered by the browser. */
adminWeb.get("/requests/:id/source-sample", staffOnly, async (c) => {
  const id = c.req.param("id");
  if (!UUID_RE.test(id)) throw new HttpError(404, "Not found.");
  const row = await c.env.DB.prepare("SELECT source_sample_ref FROM cert_requests WHERE id = ?1").bind(id).first<{ source_sample_ref: string | null }>();
  if (!row?.source_sample_ref?.startsWith("r2:")) throw new HttpError(404, "No source sample stored for this request.");
  const key = row.source_sample_ref.slice(3);
  const obj = await c.env.SAMPLES.get(key);
  if (!obj) throw new HttpError(404, "The source sample is no longer in storage.");
  const name = key.split("/").pop()!.replace(/[^A-Za-z0-9._-]/g, "_");
  return new Response(obj.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-disposition": `attachment; filename="${name}"`,
      "cache-control": "no-store",
    },
  });
});

adminWeb.get("/certificates", staffOnly, async (c) => {
  const status = CERT_STATUSES.includes(c.req.query("status") ?? "") ? c.req.query("status")! : "";
  const rows = (await c.env.DB.prepare(
    `SELECT c.serial, r.cn_handle, c.not_before, c.not_after, c.status, v.reason AS revoke_reason, d.github_login,
            c.staff_ca_serial, s.login_snapshot AS staff_login,
            (SELECT COUNT(*) FROM audit_log a WHERE a.action = 'certificate.revoke.self' AND a.target_id = c.serial) AS self_revoked
       FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id JOIN developers d ON d.id = c.developer_id
       LEFT JOIN revocations v ON v.serial = c.serial LEFT JOIN staff_cas s ON s.serial = c.staff_ca_serial
      WHERE (?1 = '' OR c.status = ?1) ORDER BY c.not_before DESC LIMIT 200`,
  ).bind(status).all<AdminCertRow>()).results;
  return view(c, { title: "Certificates", active: "/admin/certificates", ...NAV }, <CertificatesPage rows={rows} status={status} reasons={REVOCATION_REASONS} />);
});

adminWeb.get("/blocklist", staffOnly, async (c) =>
  view(c, { title: "Blocklist", active: "/admin/blocklist", ...NAV }, <BlocklistPage entries={await getBlocklistEntries(c.env)} />));

adminWeb.get("/audit", staffOnly, async (c) =>
  view(c, { title: "Audit log", active: "/admin/audit", ...NAV }, <AuditPage rows={await recentAudit(c, 500)} />));

// ---- Staff CAs ------------------------------------------------------------------------------------------------------------------
adminWeb.get("/staff-cas", staffOnly, async (c) =>
  view(c, { title: "Staff CAs", active: "/admin/staff-cas", ...NAV }, <StaffCasPage rows={await listStaffCas(c.env)} proposals={await listOpenProposals(c.env)} me={me(c)} />));

const SERIAL_RE = /^[0-9A-Fa-f]{2,40}$/;
async function staffCaOr404(c: Context<AppEnv>) {
  const serial = c.req.param("serial") ?? "";
  const ca = SERIAL_RE.test(serial) ? await getStaffCaRow(c.env, serial) : null;
  if (!ca) throw new HttpError(404, "Staff CA not found.");
  return ca;
}
const openProposal = async (c: Context<AppEnv>, serial: string): Promise<ProposalRow | null> =>
  (await listOpenProposals(c.env)).find((p) => p.staff_ca_serial === serial) ?? null;

adminWeb.get("/staff-cas/:serial", staffOnly, async (c) => {
  const ca = await staffCaOr404(c);
  const history = (await c.env.DB.prepare(
    "SELECT id, at, actor_id, actor_login, action, target_type, target_id, note FROM audit_log WHERE target_type = 'staff_ca' AND target_id = ?1 ORDER BY at DESC, id DESC",
  ).bind(ca.serial).all<AuditRow>()).results;
  return view(c, { title: `Staff CA ${ca.login_snapshot}`, active: "/admin/staff-cas", ...NAV },
    <StaffCaDetailPage ca={ca} authors={await affectedCerts(c.env, ca.serial)} proposal={await openProposal(c, ca.serial)} me={me(c)} history={history} />);
});

adminWeb.get("/staff-cas/:serial/propose-revoke", staffOnly, async (c) => {
  const ca = await staffCaOr404(c);
  if (ca.status === "revoked") throw new HttpError(409, "That staff CA is already revoked.");
  return view(c, { title: "Propose revocation", active: "/admin/staff-cas", ...NAV },
    <ProposeRevokePage ca={ca} authors={await affectedCerts(c.env, ca.serial)} open={!!(await openProposal(c, ca.serial))} />);
});

// ---- Users / roles (admin only) -------------------------------------------------------------------------------------------------
adminWeb.get("/users", adminOnly, async (c) => {
  const role = ["user", "staff", "admin"].includes(c.req.query("role") ?? "") ? c.req.query("role")! : "";
  const q = (c.req.query("q") ?? "").trim().slice(0, 64);
  const rows = (await c.env.DB.prepare(
    `SELECT d.id, d.github_login, d.role, d.created_at, d.role_updated_at, s.status AS ca_status, s.needs_retirement
       FROM developers d LEFT JOIN staff_cas s ON s.github_id = d.id AND s.status = 'active'
      WHERE (?1 = '' OR d.role = ?1) AND (?2 = '' OR d.github_login LIKE ?3 ESCAPE '\\' OR d.id = ?2)
      ORDER BY CASE d.role WHEN 'admin' THEN 0 WHEN 'staff' THEN 1 ELSE 2 END, d.github_login LIMIT 300`,
  ).bind(role, q, `%${escapeLike(q)}%`).all<UserRow>()).results;
  return view(c, { title: "Users", active: "/admin/users", ...NAV }, <UsersPage rows={rows} q={q} role={role} me={me(c)} />);
});

// ---- Developer block register ---------------------------------------------------------------------------------------------------
adminWeb.get("/blocked", staffOnly, async (c) => {
  const q = (c.req.query("q") ?? "").trim().slice(0, 64);
  const { developers, emails } = await listBlocked(c.env, q);
  return view(c, { title: "Blocked developers", active: "/admin/blocked", ...NAV }, <BlockedPage developers={developers} emails={emails} q={q} now={nowIso()} />);
});

adminWeb.get("/blocked/preview", staffOnly, async (c) => {
  const id = (c.req.query("github_id") ?? "").trim();
  if (!/^[0-9]{1,12}$/.test(id)) throw new HttpError(400, "A numeric GitHub id is required.");
  const dev = await c.env.DB.prepare("SELECT github_login FROM developers WHERE id = ?1").bind(id).first<{ github_login: string }>();
  const pending = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM cert_requests WHERE developer_id = ?1 AND status = 'pending'").bind(id).first<{ n: number }>();
  const block = await c.env.DB.prepare("SELECT * FROM blocked_developers WHERE github_id = ?1").bind(id).first<BlockedDeveloperRow>();
  return view(c, { title: "Block a developer", active: "/admin/blocked", ...NAV },
    <BlockPreviewPage githubId={id} login={dev?.github_login ?? "(never signed in)"} certs={await activeCertsOf(c.env, id)} pending={pending?.n ?? 0}
      alreadyBlocked={!!block && isActive(block)} isStaffTarget={isStaffRole(await getRole(c.env, id))} />);
});

adminWeb.get("/developers/:id", staffOnly, async (c) => {
  const id = c.req.param("id") ?? "";
  if (!/^[0-9]{1,12}$/.test(id)) throw new HttpError(404, "Not found.");
  const dev = await c.env.DB.prepare("SELECT id, github_login, role FROM developers WHERE id = ?1").bind(id).first<{ id: string; github_login: string; role: string }>();
  if (!dev) throw new HttpError(404, "Developer not found.");
  const block = (await c.env.DB.prepare("SELECT * FROM blocked_developers WHERE github_id = ?1").bind(id).first<BlockedDeveloperRow>()) ?? null;
  const requests = (await c.env.DB.prepare("SELECT id, cn_handle, status, email, created_at FROM cert_requests WHERE developer_id = ?1 ORDER BY created_at DESC").bind(id).all<DeveloperRequestRow>()).results;
  const certs = (await c.env.DB.prepare(
    `SELECT c.serial, r.cn_handle, c.not_after, c.status, c.staff_ca_serial FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id
      WHERE c.developer_id = ?1 ORDER BY c.not_before DESC`,
  ).bind(id).all<DeveloperCertRow>()).results;
  return view(c, { title: `Developer ${dev.github_login}`, active: "/admin/blocked", ...NAV },
    <DeveloperAdminPage githubId={id} login={dev.github_login} role={dev.role} block={block} blockLive={!!block && isActive(block)} requests={requests} certs={certs} />);
});