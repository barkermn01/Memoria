import type { FC } from "hono/jsx";
import type { AuditRow } from "../audit";
import { Alert, Badge, Card, describe, EmptyState, Field, fmtDate, PageHead, StatusBadge, Table } from "./components";

export interface Counts {
  pending: number; approved: number; denied: number; active: number; revoked: number; blocklist: number; unverified: number; blocked: number; staffCas: number;
}

export interface ReqRow {
  id: string; cn_handle: string; email: string; email_verified: number; status: string; created_at: string; github_login: string; has_sample: number;
}

export interface AdminRequestDetail {
  id: string; cn_handle: string; org: string | null; email: string; email_verified: number; nexus_handle: string | null; github_handle: string | null;
  discord_handle: string | null; email_in_cert: number; source_sample_ref: string | null; status: string; review_reason: string | null; reviewed_by: string | null;
  reviewed_by_login: string | null; created_at: string; reviewed_at: string | null; github_login: string; developer_id: string;
}

export interface AdminCertRow {
  serial: string; cn_handle: string; not_before: string; not_after: string; status: string; revoke_reason: string | null; github_login: string;
  staff_ca_serial: string | null; staff_login: string | null; self_revoked: number;
}

export const AuditTable: FC<{ rows: AuditRow[] }> = ({ rows }) =>
  rows.length ? (
    <Table headers={["When", "Who", "Action", "Target", "Note"]} caption="Audit log">
      {rows.map((a) => (
        <tr>
          <td class="nowrap">{fmtDate(a.at)}</td>
          <td>{a.actor_login} <span class="muted small mono">#{a.actor_id}</span></td>
          <td><Badge kind="info">{a.action}</Badge></td>
          <td>
            <span class="muted small">{a.target_type}</span>{" "}
            {a.target_type === "request" ? <a href={`/admin/requests/${a.target_id}`}><code>{a.target_id.slice(0, 8)}</code></a> : a.target_type === "staff_ca" ? <a href={`/admin/staff-cas/${a.target_id}`}><code>{a.target_id.slice(0, 12)}…</code></a> : a.target_type === "developer" ? <a href={`/admin/developers/${a.target_id}`}><code>{a.target_id}</code></a> : <code class="hash nowrap" title={a.target_id}>{a.target_id.length > 16 ? a.target_id.slice(0, 12) + "…" : a.target_id}</code>}
          </td>
          <td>{a.note ?? ""}</td>
        </tr>
      ))}
    </Table>
  ) : (
    <EmptyState title="Nothing recorded yet"><p>Approvals, denials, revocations and blocklist changes appear here.</p></EmptyState>
  );

export const DashboardPage: FC<{ counts: Counts; recent: AuditRow[] }> = ({ counts, recent }) => (
  <>
    <PageHead title="Staff dashboard" subtitle="Review certificate requests, manage certificates and the DLL blocklist." />
    <div class="grid grid-4">
      <a class="card stat" href="/admin/pending"><div class="num">{counts.pending}</div><div class="label">Pending requests <StatusBadge status="pending" /></div></a>
      <a class="card stat" href="/admin/requests?status=approved"><div class="num">{counts.approved}</div><div class="label">Approved requests</div></a>
      <a class="card stat" href="/admin/requests?status=denied"><div class="num">{counts.denied}</div><div class="label">Denied requests</div></a>
      <a class="card stat" href="/admin/certificates?status=active"><div class="num">{counts.active}</div><div class="label">Active certificates</div></a>
      <a class="card stat" href="/admin/certificates?status=revoked"><div class="num">{counts.revoked}</div><div class="label">Revoked certificates</div></a>
      <a class="card stat" href="/admin/blocklist"><div class="num">{counts.blocklist}</div><div class="label">Blocked DLL hashes</div></a>
      <a class="card stat" href="/admin/blocked"><div class="num">{counts.blocked}</div><div class="label">Blocked developers / emails</div></a>
      <a class="card stat" href="/admin/staff-cas"><div class="num">{counts.staffCas}</div><div class="label">Active staff CAs</div></a>
    </div>
    <Card title="Recent activity" actions={<a class="btn btn-ghost btn-sm" href="/admin/audit">Full audit log</a>}>
      <AuditTable rows={recent} />
    </Card>
  </>
);

const RequestsTable: FC<{ rows: ReqRow[]; caption: string }> = ({ rows, caption }) => (
  <Table headers={["Handle", "GitHub", "Email", "Status", "Sample", "Submitted", ""]} caption={caption}>
    {rows.map((r) => (
      <tr>
        <td><strong>{r.cn_handle}</strong></td>
        <td>{r.github_login}</td>
        <td>{r.email_verified ? <StatusBadge status="verified" /> : <StatusBadge status="unverified" label="not verified" />}</td>
        <td><StatusBadge status={r.status} /></td>
        <td>{r.has_sample ? "yes" : "no"}</td>
        <td class="nowrap">{fmtDate(r.created_at)}</td>
        <td><a class="btn btn-secondary btn-sm" href={`/admin/requests/${r.id}`}>Review</a></td>
      </tr>
    ))}
  </Table>
);

export const PendingPage: FC<{ rows: ReqRow[] }> = ({ rows }) => (
  <>
    <PageHead title="Pending requests" subtitle="Oldest first. Open a request to review the CSR, the source sample and approve or deny." />
    {rows.length ? <RequestsTable rows={rows} caption="Pending requests" /> : <EmptyState title="No pending requests"><p>Nothing is waiting for review.</p></EmptyState>}
  </>
);

export const RequestsPage: FC<{ rows: ReqRow[]; status: string; q: string }> = ({ rows, status, q }) => (
  <>
    <PageHead title="All requests" subtitle="Filter by status or search by handle / GitHub login." />
    <form class="filters" method="get" action="/admin/requests" role="search">
      <Field id="status" label="Status">
        <select id="status" name="status">
          {["", "pending", "approved", "denied"].map((s) => <option value={s} selected={s === status}>{s || "any"}</option>)}
        </select>
      </Field>
      <Field id="q" label="Search" class="grow">
        <input type="search" id="q" name="q" value={q} placeholder="handle or GitHub login" maxlength={64} />
      </Field>
      <button class="btn" type="submit">Filter</button>
      <a class="btn btn-ghost" href="/admin/requests">Reset</a>
    </form>
    {rows.length ? <RequestsTable rows={rows} caption="Requests" /> : <EmptyState title="No requests match"><p>Try another status or search term.</p></EmptyState>}
  </>
);

export const RequestDetailPage: FC<{
  r: AdminRequestDetail; subject: string | null; fingerprint: string | null; history: AuditRow[]; next: string;
}> = ({ r, subject, fingerprint, history, next }) => (
  <>
    <PageHead title={`Request: ${r.cn_handle}`} subtitle={<>from <strong>{r.github_login}</strong> <span class="mono muted">#{r.developer_id}</span> &middot; {fmtDate(r.created_at)}</>}>
      <StatusBadge status={r.status} />
      <a class="btn btn-ghost btn-sm" href={`/admin/developers/${r.developer_id}`}>Developer</a>
    </PageHead>
    <Card title="Applicant">
      <dl class="kv">
        <dt>Request id</dt><dd><code>{r.id}</code></dd>
        <dt>Handle (CN)</dt><dd>{r.cn_handle}</dd>
        <dt>Email</dt><dd>{r.email} {r.email_verified ? <StatusBadge status="verified" label="email verified" /> : <StatusBadge status="unverified" label="email NOT verified" />}</dd>
        <dt>Email in certificate</dt><dd>{r.email_in_cert ? "Yes, the developer opted in (public in every signed DLL)" : "No (kept server-side only)"}</dd>
        <dt>Organisation</dt><dd>{r.org ?? "-"}</dd>
        <dt>Nexus</dt><dd>{r.nexus_handle ?? "-"}</dd>
        <dt>GitHub handle</dt><dd>{r.github_handle ?? "-"}</dd>
        <dt>Discord</dt><dd>{r.discord_handle ?? "-"}</dd>
      </dl>
    </Card>
    <Card title="CSR">
      <dl class="kv">
        <dt>CSR subject</dt><dd class="mono">{subject ?? "unreadable"}</dd>
        <dt>Public key fingerprint</dt><dd class="hash">{fingerprint ?? "unreadable"}</dd>
      </dl>
      <p class="muted small">The certificate subject is built from the form fields above, not from the CSR subject. The container has already verified proof of possession.</p>
    </Card>
    <Card title="Source sample (staff only)">
      {r.source_sample_ref?.startsWith("r2:") ? (
        <>
          <p>Stored privately in R2. Download it only to scan it; never forward it. Retention policy is still an open question.</p>
          <a class="btn btn-secondary" href={`/admin/requests/${r.id}/source-sample`}>Download source sample</a>
        </>
      ) : r.source_sample_ref ? (
        <p>Reference supplied through the API: <code>{r.source_sample_ref}</code> (no file stored)</p>
      ) : (
        <p class="muted">No source sample was provided.</p>
      )}
    </Card>
    <Card title="Review history">
      {history.length ? (
        <ul class="timeline">
          {history.map((a) => (
            <li>
              <strong>{a.action}</strong> by {a.actor_login} <span class="muted small mono">#{a.actor_id}</span>
              <div class="muted small">{fmtDate(a.at)}</div>
              {a.note ? <div>{a.note}</div> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p class="muted">No review actions yet.</p>
      )}
    </Card>
    {r.status === "pending" ? (
      <Card title="Decision">
        {!r.email_verified ? <Alert kind="warn"><p>The email address is not verified, so approval is blocked.</p></Alert> : null}
        <form method="post" action={`/admin/${r.id}/approve`}>
          <input type="hidden" name="next" value={next} />
          <Field id="approve-note" label="Note (optional)" hint="Stored in the audit log.">
            <input type="text" id="approve-note" name="reason" maxlength={500} {...describe("approve-note", true)} />
          </Field>
          <button class="btn btn-ok" type="submit" disabled={!r.email_verified}>Approve and issue certificate</button>
        </form>
        <hr class="sep" />
        <form method="post" action={`/admin/${r.id}/deny`}>
          <input type="hidden" name="next" value={next} />
          <Field id="deny-note" label="Reason for denying" required hint="Emailed to the applicant and stored in the audit log.">
            <input type="text" id="deny-note" name="reason" required maxlength={500} {...describe("deny-note", true)} />
          </Field>
          <button class="btn btn-danger" type="submit">Deny request</button>
        </form>
        <hr class="sep" />
        <p class="muted">If the applicant is abusive, block the developer. You see their certificates and choose whether to revoke them on the next page.</p>
        <a class="btn btn-danger btn-sm" href={`/admin/blocked/preview?github_id=${r.developer_id}`}>Block developer</a>
      </Card>
    ) : (
      <Card title="Decision">
        <p>
          <StatusBadge status={r.status} /> by <strong>{r.reviewed_by_login ?? r.reviewed_by ?? "unknown"}</strong>
          {r.reviewed_by && /^[0-9]+$/.test(r.reviewed_by) ? <span class="muted small mono"> #{r.reviewed_by}</span> : null} on {fmtDate(r.reviewed_at)}
        </p>
        <p>Reason / note: {r.review_reason ?? "none"}</p>
        <hr class="sep" />
        <p class="muted">If the applicant is abusive, block the developer. You see their certificates and choose whether to revoke them on the next page.</p>
        <a class="btn btn-danger btn-sm" href={`/admin/blocked/preview?github_id=${r.developer_id}`}>Block developer</a>
      </Card>
    )}
  </>
);

export const CertificatesPage: FC<{ rows: AdminCertRow[]; status: string; reasons: readonly string[] }> = ({ rows, status, reasons }) => (
  <>
    <PageHead title="Certificates" subtitle="Revoking republishes the revocation list of the staff CA that issued the certificate." />
    <form class="filters" method="get" action="/admin/certificates">
      <Field id="status" label="Status">
        <select id="status" name="status">
          {["", "active", "revoked"].map((s) => <option value={s} selected={s === status}>{s || "any"}</option>)}
        </select>
      </Field>
      <button class="btn" type="submit">Filter</button>
      <a class="btn btn-ghost" href="/admin/certificates">Reset</a>
    </form>
    {rows.length ? (
      <Table headers={["Serial", "Handle", "Developer", "Staff CA", "Valid until", "Status", "Revoke"]} caption="Certificates">
        {rows.map((c) => (
          <tr>
            <td><code>{c.serial}</code></td>
            <td><strong>{c.cn_handle}</strong></td>
            <td>{c.github_login}</td>
            <td>{c.staff_ca_serial ? <a href={`/admin/staff-cas/${c.staff_ca_serial}`}>{c.staff_login ?? c.staff_ca_serial.slice(0, 8)}</a> : <span class="muted">none</span>}</td>
            <td class="nowrap">{fmtDate(c.not_after)}</td>
            <td><StatusBadge status={c.status} />{c.revoke_reason ? <div class="muted small">{c.revoke_reason}</div> : null}{c.self_revoked ? <div class="muted small">revoked by the developer</div> : null}</td>
            <td>
              {c.status === "active" ? (
                <form class="inline-form" method="post" action={`/admin/certificates/${c.serial}/revoke`}>
                  <input type="hidden" name="next" value={`/admin/certificates${status ? `?status=${status}` : ""}`} />
                  <label class="sr-only" for={`reason-${c.serial}`}>Revocation reason for {c.serial}</label>
                  <select id={`reason-${c.serial}`} name="reason">{reasons.map((x) => <option>{x}</option>)}</select>
                  <button class="btn btn-danger btn-sm" type="submit">Revoke</button>
                </form>
              ) : null}
            </td>
          </tr>
        ))}
      </Table>
    ) : (
      <EmptyState title="No certificates"><p>Approve a request to issue the first certificate.</p></EmptyState>
    )}
  </>
);

export const BlocklistPage: FC<{ entries: { sha256: string; reason: string }[] }> = ({ entries }) => (
  <>
    <PageHead title="DLL hash blocklist" subtitle="Authenticode SHA-256 hashes the loader refuses, even when correctly signed. Published as a signed list." />
    <Card title="Block a hash">
      <form method="post" action="/admin/blocklist">
        <input type="hidden" name="next" value="/admin/blocklist" />
        <Field id="sha256" label="Authenticode SHA-256" required hint="64 hex characters (the verify command prints it).">
          <input type="text" id="sha256" name="sha256" required pattern="[0-9A-Fa-f]{64}" maxlength={64} class="mono" {...describe("sha256", true)} />
        </Field>
        <Field id="reason" label="Reason" required>
          <input type="text" id="reason" name="reason" required maxlength={500} />
        </Field>
        <button class="btn btn-danger" type="submit">Block hash</button>
      </form>
    </Card>
    {entries.length ? (
      <Table headers={["SHA-256", "Reason", ""]} caption="Blocked hashes">
        {entries.map((b) => (
          <tr>
            <td class="hash">{b.sha256}</td>
            <td>{b.reason}</td>
            <td>
              <form method="post" action="/admin/blocklist/remove">
                <input type="hidden" name="next" value="/admin/blocklist" />
                <input type="hidden" name="sha256" value={b.sha256} />
                <button class="btn btn-ghost btn-sm" type="submit">Remove</button>
              </form>
            </td>
          </tr>
        ))}
      </Table>
    ) : (
      <EmptyState title="The blocklist is empty"><p>Block a hash above to publish it to every loader.</p></EmptyState>
    )}
  </>
);

export const AuditPage: FC<{ rows: AuditRow[] }> = ({ rows }) => (
  <>
    <PageHead title="Audit log" subtitle="Every approval, denial, revocation and blocklist change. Staff are identified by numeric GitHub id; the login is a display snapshot." />
    <AuditTable rows={rows} />
  </>
);
