import { requireStaff } from "./auth";
import { addBlockEntry, getBlocklistEntries, publishIssuingCrl, reasonCodeOf, removeBlockEntry, REVOCATION_REASONS } from "./crl";
import { createEmailSender } from "./email";
import type { Env } from "./env";
import { signCsr } from "./signer";
import { HttpError, escapeHtml, json, nowIso, readBody } from "./util";
import issuingCertPem from "../pki/issuing.crt.pem";

interface PendingRow {
  id: string; cn_handle: string; org: string | null; email: string; email_verified: number;
  nexus_handle: string | null; github_handle: string | null; discord_handle: string | null;
  source_sample_ref: string | null; created_at: string; github_login: string;
}
interface CertRow { serial: string; cn_handle: string; not_after: string; status: string; revoke_reason: string | null }

const wantsHtml = (req: Request) => (req.headers.get("accept") ?? "").includes("text/html");
const isForm = (req: Request) => (req.headers.get("content-type") ?? "").includes("application/x-www-form-urlencoded");

/** Form posts from the admin UI go back to the page; API clients get JSON. */
function done(req: Request, data: unknown): Response {
  return isForm(req) ? new Response(null, { status: 303, headers: { location: "/admin/pending" } }) : json(data);
}

/** GET /admin/pending */
export async function adminPending(req: Request, env: Env): Promise<Response> {
  await requireStaff(req, env);
  const pending = (await env.DB.prepare(
    `SELECT r.id, r.cn_handle, r.org, r.email, r.email_verified, r.nexus_handle, r.github_handle, r.discord_handle,
            r.source_sample_ref, r.created_at, d.github_login
       FROM cert_requests r JOIN developers d ON d.id = r.developer_id WHERE r.status = 'pending' ORDER BY r.created_at`,
  ).all<PendingRow>()).results;

  if (!wantsHtml(req)) return json({ pending });

  const certs = (await env.DB.prepare(
    `SELECT c.serial, r.cn_handle, c.not_after, c.status, v.reason AS revoke_reason
       FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id LEFT JOIN revocations v ON v.serial = c.serial
      ORDER BY c.not_before DESC LIMIT 100`,
  ).all<CertRow>()).results;
  const blocklist = await getBlocklistEntries(env);
  return html(renderPage(pending, certs, blocklist));
}

/** POST /admin/:id/approve */
export async function adminApprove(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const row = await env.DB.prepare("SELECT * FROM cert_requests WHERE id = ?1").bind(id).first<any>();
  if (!row) throw new HttpError(404, "Unknown request.");
  if (row.status !== "pending") throw new HttpError(409, `Request is already ${row.status}.`);
  if (!row.email_verified) throw new HttpError(409, "The requester has not verified their email address yet.");

  const body = await readBody(req);
  const issued = await signCsr(env, row.csr_pem, {
    cn: row.cn_handle, org: row.org ?? undefined, email: row.email,
    nexus: row.nexus_handle ?? undefined, github: row.github_handle ?? undefined, discord: row.discord_handle ?? undefined,
  });
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO certificates (serial, cert_request_id, developer_id, public_key_pem, not_before, not_after, cert_pem, status)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active')`,
    ).bind(issued.serial, id, row.developer_id, issued.publicKeyPem, issued.notBefore, issued.notAfter, issued.certPem),
    env.DB.prepare(
      "UPDATE cert_requests SET status = 'approved', reviewed_by = ?2, review_reason = ?3, reviewed_at = ?4, updated_at = ?4 WHERE id = ?1 AND status = 'pending'",
    ).bind(id, staff.login, String(body.reason ?? "").slice(0, 500) || null, now),
  ]);

  await createEmailSender(env).send({
    to: row.email,
    subject: "Memoria signing: your certificate was approved",
    text: `Your certificate request ${id} was approved (serial ${issued.serial}). Fetch it with the compiler, or:\n\n${issued.certPem}\n${issuingCertPem}`,
  });
  return done(req, { id, status: "approved", serial: issued.serial });
}

/** POST /admin/:id/deny */
export async function adminDeny(req: Request, env: Env, id: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  const body = await readBody(req);
  const reason = String(body.reason ?? "").slice(0, 500) || "no reason given";
  const now = nowIso();
  const res = await env.DB.prepare(
    "UPDATE cert_requests SET status = 'denied', reviewed_by = ?2, review_reason = ?3, reviewed_at = ?4, updated_at = ?4 WHERE id = ?1 AND status = 'pending'",
  ).bind(id, staff.login, reason, now).run();
  if (!res.meta.changes) throw new HttpError(409, "Request not found or not pending.");
  const row = await env.DB.prepare("SELECT email FROM cert_requests WHERE id = ?1").bind(id).first<{ email: string }>();
  if (row) await createEmailSender(env).send({ to: row.email, subject: "Memoria signing: request denied", text: `Your certificate request ${id} was denied: ${reason}` });
  return done(req, { id, status: "denied" });
}

/** POST /admin/certificates/:serial/revoke {reason: "<reasonCode>[: free text]"} - republishes the Issuing CA CRL. */
export async function adminRevoke(req: Request, env: Env, serial: string): Promise<Response> {
  const staff = await requireStaff(req, env);
  if (!/^[0-9A-Fa-f]{2,40}$/.test(serial)) throw new HttpError(400, "Bad serial.");
  const body = await readBody(req);
  const reason = String(body.reason ?? "unspecified").slice(0, 500);
  const cert = await env.DB.prepare("SELECT status FROM certificates WHERE serial = ?1").bind(serial.toUpperCase()).first<{ status: string }>();
  if (!cert) throw new HttpError(404, "Unknown certificate.");
  if (cert.status === "revoked") throw new HttpError(409, "Already revoked.");
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO revocations (serial, reason, revoked_by, revoked_at) VALUES (?1, ?2, ?3, ?4)").bind(serial.toUpperCase(), reason, staff.login, now),
    env.DB.prepare("UPDATE certificates SET status = 'revoked' WHERE serial = ?1").bind(serial.toUpperCase()),
  ]);
  await publishIssuingCrl(env);
  return done(req, { serial: serial.toUpperCase(), status: "revoked", reasonCode: reasonCodeOf(reason) });
}

/** POST /admin/blocklist {sha256, reason} */
export async function adminBlockAdd(req: Request, env: Env): Promise<Response> {
  await requireStaff(req, env);
  const b = await readBody(req);
  await addBlockEntry(env, String(b.sha256 ?? ""), String(b.reason ?? ""));
  return done(req, { blocked: String(b.sha256).toLowerCase() });
}

/** POST /admin/blocklist/remove {sha256} */
export async function adminBlockRemove(req: Request, env: Env): Promise<Response> {
  await requireStaff(req, env);
  const b = await readBody(req);
  await removeBlockEntry(env, String(b.sha256 ?? ""));
  return done(req, { removed: String(b.sha256).toLowerCase() });
}

// ---- Worker-rendered admin UI -------------------------------------------------------------------
function html(body: string): Response {
  return new Response(body, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    },
  });
}

function renderPage(pending: PendingRow[], certs: CertRow[], blocklist: { sha256: string; reason: string }[]): string {
  const e = escapeHtml;
  const handles = (r: PendingRow) =>
    [r.nexus_handle && `Nexus: ${r.nexus_handle}`, r.github_handle && `GitHub: ${r.github_handle}`, r.discord_handle && `Discord: ${r.discord_handle}`].filter(Boolean).join(", ");
  const pendingHtml = pending.length
    ? pending.map((r) => `
      <section>
        <h3>${e(r.cn_handle)} <small>(request ${e(r.id)})</small></h3>
        <p>GitHub login: <b>${e(r.github_login)}</b> &middot; Email: ${e(r.email)} ${r.email_verified ? "(verified)" : "<b>(NOT verified)</b>"}
           &middot; Org: ${e(r.org ?? "-")} &middot; ${e(handles(r) || "no platform handles")}</p>
        <p>Source sample ref (staff only): ${e(r.source_sample_ref ?? "none")}</p>
        <form method="post" action="/admin/${e(r.id)}/approve"><input name="reason" placeholder="note (optional)"><button>Approve</button></form>
        <form method="post" action="/admin/${e(r.id)}/deny"><input name="reason" placeholder="reason" required><button>Deny</button></form>
      </section>`).join("")
    : "<p>No pending requests.</p>";
  const reasons = REVOCATION_REASONS.map((x) => `<option>${e(x)}</option>`).join("");
  const certHtml = certs.map((c) => `
      <tr><td><code>${e(c.serial)}</code></td><td>${e(c.cn_handle)}</td><td>${e(c.not_after)}</td><td>${e(c.status)}${c.revoke_reason ? ` (${e(c.revoke_reason)})` : ""}</td>
      <td>${c.status === "active" ? `<form method="post" action="/admin/certificates/${e(c.serial)}/revoke"><select name="reason">${reasons}</select><button>Revoke</button></form>` : ""}</td></tr>`).join("");
  const blockHtml = blocklist.map((b) => `<tr><td><code>${e(b.sha256)}</code></td><td>${e(b.reason)}</td>
      <td><form method="post" action="/admin/blocklist/remove"><input type="hidden" name="sha256" value="${e(b.sha256)}"><button>Remove</button></form></td></tr>`).join("");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><title>Memoria signing admin</title>
<style>body{font:15px system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem}section{border:1px solid #888;padding:.5rem 1rem;margin:1rem 0}
form{display:inline-block;margin-right:1rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #aaa;padding:.25rem .5rem;text-align:left}</style>
<h1>Memoria signing admin <small>(TEST PKI)</small></h1>
<h2>Pending requests</h2>${pendingHtml}
<h2>Certificates</h2><table><tr><th>Serial</th><th>Handle</th><th>Not after</th><th>Status</th><th></th></tr>${certHtml}</table>
<h2>DLL hash blocklist</h2><table><tr><th>Authenticode SHA-256</th><th>Reason</th><th></th></tr>${blockHtml}</table>
<form method="post" action="/admin/blocklist"><input name="sha256" placeholder="64-hex Authenticode hash" size="70" required><input name="reason" placeholder="reason" required><button>Block hash</button></form>
</html>`;
}
