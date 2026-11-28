import type { FC } from "hono/jsx";
import type { AuditRow } from "../audit";
import type { ActiveCert, BlockedDeveloperRow, BlockedEmailRow } from "../blocks";
import type { AffectedCert, ProposalRow, StaffCaRow } from "../staffca";
import { Alert, Badge, Card, describe, EmptyState, Field, fmtDate, PageHead, StatusBadge, Table } from "./components";
import { AuditTable } from "./admin";

// Staff CAs (two-person revocation), the Users/roles page and the developer block register. Server-rendered, no inline style or script.

export interface Me { githubId: string; admin: boolean }
export type StaffCaListRow = StaffCaRow & { authors: number; active_authors: number };

const caKind = (s: string) => (s === "active" ? "active" : s === "revoked" ? "revoked" : "neutral");

const RevokeNote: FC = () => (
  <p class="muted small">
    <strong>Retire</strong> is offboarding: the CA can issue nothing new, its existing certificates stay valid and it is on no CRL.{" "}
    <strong>Revoke</strong> is for abuse: it goes on the Issuing CA CRL and every certificate under it is refused. It needs two different people.
  </p>
);

const ProposalCard: FC<{ p: ProposalRow; me: Me; next: string }> = ({ p, me, next }) => (
  <div class="card">
    <div class="card-head"><h2>Open revocation proposal</h2><Badge kind="info">expires {fmtDate(p.expires_at)}</Badge></div>
    <p>
      Proposed by <strong>{p.proposed_by_login}</strong> <span class="muted small mono">#{p.proposed_by_id}</span> on {fmtDate(p.created_at)}. {p.affected_certs} active certificate(s) would be refused.
    </p>
    <p>Reason: {p.reason}</p>
    {p.proposed_by_id === me.githubId ? (
      <Alert kind="info"><p>You proposed this, so a second staff member must confirm it. You can withdraw it.</p></Alert>
    ) : (
      <form method="post" action={`/admin/staff-cas/proposals/${p.id}/confirm`}>
        <input type="hidden" name="next" value={next} />
        <button class="btn btn-danger" type="submit">Confirm: revoke this staff CA</button>
      </form>
    )}
    {p.proposed_by_id === me.githubId || me.admin ? (
      <form method="post" action={`/admin/staff-cas/proposals/${p.id}/cancel`}>
        <input type="hidden" name="next" value={next} />
        <button class="btn btn-ghost btn-sm" type="submit">Cancel proposal</button>
      </form>
    ) : null}
  </div>
);

export const StaffCasPage: FC<{ rows: StaffCaListRow[]; proposals: ProposalRow[]; me: Me }> = ({ rows, proposals, me }) => (
  <>
    <PageHead title="Staff CAs" subtitle="Each approving staff member signs certificates with their own CA under the Issuing CA, so everything one person signed can be rejected at once." />
    <RevokeNote />
    {proposals.map((p) => <ProposalCard p={p} me={me} next="/admin/staff-cas" />)}
    {rows.length ? (
      <Table headers={["Staff CA", "Staff member", "Status", "Issued", "Certificates", ""]} caption="Staff CAs">
        {rows.map((s) => (
          <tr>
            <td><a href={`/admin/staff-cas/${s.serial}`}><code title={s.serial}>{s.serial.slice(0, 12)}…</code></a></td>
            <td>{s.login_snapshot} <span class="muted small mono">#{s.github_id}</span></td>
            <td>
              <span class={`badge badge-${caKind(s.status)}`}>{s.status}</span>
              {s.needs_retirement ? <> <span class="badge badge-pending">retirement needed</span></> : null}
            </td>
            <td class="nowrap">{fmtDate(s.created_at)}</td>
            <td>{s.active_authors} active / {s.authors} total</td>
            <td>
              <div class="inline-form">
                {s.status === "active" && (s.github_id === me.githubId || me.admin) ? (
                  <form class="inline-form" method="post" action={`/admin/staff-cas/${s.serial}/retire`}>
                    <input type="hidden" name="next" value="/admin/staff-cas" />
                    <button class="btn btn-secondary btn-sm" type="submit">Retire</button>
                  </form>
                ) : null}
                {s.status !== "revoked" ? <a class="btn btn-danger btn-sm" href={`/admin/staff-cas/${s.serial}/propose-revoke`}>Propose revocation</a> : null}
              </div>
            </td>
          </tr>
        ))}
      </Table>
    ) : (
      <EmptyState title="No staff CAs yet"><p>A staff CA is created automatically the first time a staff member approves a request.</p></EmptyState>
    )}
  </>
);

const AuthorsTable: FC<{ authors: AffectedCert[] }> = ({ authors }) =>
  authors.length ? (
    <Table headers={["Certificate", "Handle", "Developer", "Status"]} caption="Certificates issued under this staff CA">
      {authors.map((a) => (
        <tr>
          <td><code>{a.serial}</code></td>
          <td><strong>{a.cn_handle}</strong></td>
          <td>{a.github_login} <span class="muted small mono">#{a.developer_id}</span></td>
          <td><StatusBadge status={a.status} /></td>
        </tr>
      ))}
    </Table>
  ) : (
    <p class="muted">This staff CA has not issued any certificates yet.</p>
  );

const canRetire = (ca: StaffCaRow, me: Me) => ca.status === "active" && (ca.github_id === me.githubId || me.admin);
const canPropose = (ca: StaffCaRow, proposal: ProposalRow | null) => ca.status !== "revoked" && !proposal;

export const StaffCaDetailPage: FC<{ ca: StaffCaRow; authors: AffectedCert[]; proposal: ProposalRow | null; me: Me; history: AuditRow[] }> = ({ ca, authors, proposal, me, history }) => (
  <>
    <PageHead title={`Staff CA for ${ca.login_snapshot}`} subtitle={<>Serial <code>{ca.serial}</code></>}>
      <span class={`badge badge-${caKind(ca.status)}`}>{ca.status}</span>
    </PageHead>
    {ca.needs_retirement ? <Alert kind="warn"><p>This person no longer has the staff role. Their CA was NOT revoked; retire it so it can issue nothing more.</p></Alert> : null}
    <Card title="Details">
      <dl class="kv">
        <dt>Staff member</dt><dd>{ca.login_snapshot} <span class="muted small mono">#{ca.github_id}</span></dd>
        <dt>Valid</dt><dd>{fmtDate(ca.not_before)} to {fmtDate(ca.not_after)}</dd>
        <dt>Issued</dt><dd>{fmtDate(ca.created_at)}</dd>
        <dt>Retired</dt><dd>{ca.retired_at ? <>{fmtDate(ca.retired_at)} by {ca.retired_by_login}</> : "-"}</dd>
        <dt>Revoked</dt><dd>{ca.revoked_at ? <>{fmtDate(ca.revoked_at)}: {ca.revoke_reason}</> : "-"}</dd>
        <dt>Certificate</dt><dd><a href={`/pki/staff/${ca.serial}.crt`}>DER (.crt)</a> &middot; <a href={`/pki/staff/${ca.serial}.pem`}>PEM</a> &middot; <a href={`/crl/staff/${ca.serial}.crl`}>CRL</a></dd>
      </dl>
    </Card>
    <Card title="Certificates under this CA"><AuthorsTable authors={authors} /></Card>
    <Card title="History"><AuditTable rows={history} /></Card>
    {proposal ? <ProposalCard p={proposal} me={me} next={`/admin/staff-cas/${ca.serial}`} /> : null}
    {canRetire(ca, me) || canPropose(ca, proposal) ? (
      <Card title="Actions">
        <p class="muted">Retire for ordinary offboarding: the CA issues nothing more and its certificates stay valid. Propose revocation only for abuse or compromise: every certificate above is refused once a second staff member confirms.</p>
        <div class="actions">
          {canRetire(ca, me) ? (
            <form method="post" action={`/admin/staff-cas/${ca.serial}/retire`}>
              <input type="hidden" name="next" value={`/admin/staff-cas/${ca.serial}`} />
              <button class="btn btn-secondary" type="submit">Retire this CA</button>
            </form>
          ) : null}
          {canPropose(ca, proposal) ? <a class="btn btn-danger" href={`/admin/staff-cas/${ca.serial}/propose-revoke`}>Propose revocation</a> : null}
        </div>
      </Card>
    ) : null}
  </>
);

export const ProposeRevokePage: FC<{ ca: StaffCaRow; authors: AffectedCert[]; open: boolean; error?: string | null }> = ({ ca, authors, open, error }) => {
  const active = authors.filter((a) => a.status === "active");
  return (
    <>
      <PageHead title="Propose revoking a staff CA" subtitle={<>Staff CA for <strong>{ca.login_snapshot}</strong> <span class="muted mono">#{ca.github_id}</span></>} />
      <Alert kind="danger">
        <p>
          <strong>This is for abuse or compromise.</strong> Once a second staff member confirms, this CA goes on the Issuing CA CRL and all {active.length} active certificate(s) below
          are refused by loaders (after CRLs refresh, up to 24 hours). For ordinary offboarding use <em>Retire</em> instead. A proposal expires after 72 hours.
        </p>
      </Alert>
      <Card title={`Affected developers and certificates (${authors.length})`}><AuthorsTable authors={authors} /></Card>
      <Card title="Reason">
        {open ? <Alert kind="warn"><p>There is already an open proposal for this CA.</p></Alert> : null}
        <form method="post" action={`/admin/staff-cas/${ca.serial}/propose-revoke`}>
          <input type="hidden" name="next" value={`/admin/staff-cas/${ca.serial}`} />
          <Field id="reason" label="Why should this CA be revoked?" required error={error} hint="Stored in the audit log and shown to the confirming staff member.">
            <input type="text" id="reason" name="reason" required maxlength={500} {...describe("reason", true, error)} />
          </Field>
          <button class="btn btn-danger" type="submit" disabled={open}>Propose revocation</button>
          <a class="btn btn-ghost" href={`/admin/staff-cas/${ca.serial}`}>Cancel</a>
        </form>
      </Card>
    </>
  );
};

// ---- Users / roles (admin) ---------------------------------------------------------------------------------------------------------
export interface UserRow { id: string; github_login: string; role: string; created_at: string; role_updated_at: string | null; ca_status: string | null; needs_retirement: number | null }

export const UsersPage: FC<{ rows: UserRow[]; q: string; role: string; me: Me }> = ({ rows, q, role, me }) => (
  <>
    <PageHead title="Users" subtitle="Everyone who signed in with GitHub. Roles are tied to the numeric GitHub id; the login is only a display snapshot." />
    <form class="filters" method="get" action="/admin/users" role="search">
      <Field id="role-filter" label="Role">
        <select id="role-filter" name="role">
          {["", "user", "staff", "admin"].map((r) => <option value={r} selected={r === role}>{r || "any"}</option>)}
        </select>
      </Field>
      <Field id="q" label="Search" class="grow">
        <input type="search" id="q" name="q" value={q} placeholder="GitHub login or numeric id" maxlength={64} />
      </Field>
      <button class="btn" type="submit">Filter</button>
      <a class="btn btn-ghost" href="/admin/users">Reset</a>
    </form>
    <p class="muted small">
      <strong>user</strong> can request certificates. <strong>staff</strong> can review requests, run their own Staff CA, take part in two-person revocation and block developers.
      <strong> admin</strong> can do all that and manage roles. Demoting a staff member does not revoke their Staff CA; it is marked for retirement.
    </p>
    {rows.length ? (
      <Table headers={["GitHub", "Numeric id", "Role", "Staff CA", "Change role"]} caption="Users">
        {rows.map((u) => (
          <tr>
            <td><strong>{u.github_login}</strong>{u.id === me.githubId ? <> <Badge kind="info">you</Badge></> : null}</td>
            <td class="mono">{u.id}</td>
            <td><span class={`badge badge-${u.role === "user" ? "neutral" : "info"}`}>{u.role}</span></td>
            <td>
              {u.ca_status ? <span class={`badge badge-${caKind(u.ca_status)}`}>{u.ca_status}</span> : <span class="muted">none</span>}
              {u.needs_retirement ? <> <span class="badge badge-pending">retirement needed</span></> : null}
            </td>
            <td>
              <form class="inline-form" method="post" action={`/admin/users/${u.id}/role`}>
                <input type="hidden" name="next" value={`/admin/users${q || role ? `?${new URLSearchParams({ ...(q ? { q } : {}), ...(role ? { role } : {}) }).toString()}` : ""}`} />
                <label class="sr-only" for={`role-${u.id}`}>New role for {u.github_login}</label>
                <select id={`role-${u.id}`} name="role">
                  {["user", "staff", "admin"].map((r) => <option value={r} selected={r === u.role}>{r}</option>)}
                </select>
                <button class="btn btn-secondary btn-sm" type="submit">Save</button>
              </form>
            </td>
          </tr>
        ))}
      </Table>
    ) : (
      <EmptyState title="No users match"><p>Users appear here after they sign in with GitHub.</p></EmptyState>
    )}
  </>
);

// ---- Block register ----------------------------------------------------------------------------------------------------------------
const BlockFields: FC<{ idPrefix: string }> = ({ idPrefix }) => (
  <>
    <Field id={`${idPrefix}-reason`} label="Reason" required hint="Stored in the audit log and used to deny pending requests.">
      <input type="text" id={`${idPrefix}-reason`} name="reason" required maxlength={500} {...describe(`${idPrefix}-reason`, true)} />
    </Field>
    <Field id={`${idPrefix}-expires`} label="Expires (optional)" hint="Leave empty for no expiry.">
      <input type="date" id={`${idPrefix}-expires`} name="expires_at" {...describe(`${idPrefix}-expires`, true)} />
    </Field>
    <div class="check">
      <input type="checkbox" id={`${idPrefix}-show`} name="show_reason" value="1" />
      <div>
        <label for={`${idPrefix}-show`}>Show the reason to the blocked person</label>
        <p class="hint">Off by default: they only see that they are blocked.</p>
      </div>
    </div>
  </>
);

const dateOnly = (iso: string | null) => (iso ? fmtDate(iso) : "never");

export const BlockedPage: FC<{ developers: BlockedDeveloperRow[]; emails: BlockedEmailRow[]; q: string; now: string }> = ({ developers, emails, q, now }) => {
  const live = (r: { unblocked_at: string | null; expires_at: string | null }) => !r.unblocked_at && (!r.expires_at || r.expires_at > now);
  const state = (r: { unblocked_at: string | null; expires_at: string | null }) => (r.unblocked_at ? "unblocked" : r.expires_at && r.expires_at <= now ? "expired" : "blocked");
  return (
    <>
      <PageHead title="Blocked developers" subtitle="A blocked GitHub id or email address cannot submit requests, verify email or download certificates. Existing certificates stay valid unless you revoke them." />
      <form class="filters" method="get" action="/admin/blocked" role="search">
        <Field id="q" label="Search" class="grow">
          <input type="search" id="q" name="q" value={q} placeholder="GitHub login, id or email" maxlength={64} />
        </Field>
        <button class="btn" type="submit">Search</button>
        <a class="btn btn-ghost" href="/admin/blocked">Reset</a>
      </form>
      <Card title="Developer block register">
        {developers.length ? (
          <Table headers={["Developer", "Reason", "Blocked by", "Expires", "State", ""]} caption="Blocked developers">
            {developers.map((d) => (
              <tr>
                <td><a href={`/admin/developers/${d.github_id}`}>{d.login_snapshot}</a> <span class="muted small mono">#{d.github_id}</span></td>
                <td>{d.reason}{d.show_reason ? <> <Badge>shown to them</Badge></> : null}{d.certs_revoked ? <div class="muted small">{d.certs_revoked} certificate(s) revoked</div> : null}</td>
                <td>{d.blocked_by_login} <div class="muted small">{fmtDate(d.blocked_at)}</div></td>
                <td class="nowrap">{dateOnly(d.expires_at)}</td>
                <td><span class={`badge badge-${live(d) ? "revoked" : "neutral"}`}>{state(d)}</span></td>
                <td>
                  {live(d) ? (
                    <form method="post" action="/admin/blocked/developer/unblock">
                      <input type="hidden" name="next" value="/admin/blocked" />
                      <input type="hidden" name="github_id" value={d.github_id} />
                      <button class="btn btn-ghost btn-sm" type="submit">Unblock</button>
                    </form>
                  ) : null}
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <EmptyState title="No blocked developers"><p>Nobody is on the developer block register.</p></EmptyState>
        )}
      </Card>
      <Card title="Blocked email addresses">
        {emails.length ? (
          <Table headers={["Email address", "Reason", "Blocked by", "Expires", "State", ""]} caption="Blocked email addresses">
            {emails.map((m) => (
              <tr>
                <td class="mono">{m.email_norm}</td>
                <td>{m.reason}{m.show_reason ? <> <Badge>shown to them</Badge></> : null}</td>
                <td>{m.blocked_by_login} <div class="muted small">{fmtDate(m.blocked_at)}</div></td>
                <td class="nowrap">{dateOnly(m.expires_at)}</td>
                <td><span class={`badge badge-${live(m) ? "revoked" : "neutral"}`}>{state(m)}</span></td>
                <td>
                  {live(m) ? (
                    <form method="post" action="/admin/blocked/email/unblock">
                      <input type="hidden" name="next" value="/admin/blocked" />
                      <input type="hidden" name="email" value={m.email_norm} />
                      <button class="btn btn-ghost btn-sm" type="submit">Unblock</button>
                    </form>
                  ) : null}
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <EmptyState title="No blocked email addresses"><p>No email address is on the block register.</p></EmptyState>
        )}
      </Card>
      <Card title="Block a developer">
        <form method="get" action="/admin/blocked/preview">
          <Field id="block-id" label="Numeric GitHub id" required hint="Find it on the developer's request or at api.github.com/users/<login>.">
            <input type="text" id="block-id" name="github_id" required pattern="[0-9]{1,12}" inputmode="numeric" maxlength={12} class="mono" {...describe("block-id", true)} />
          </Field>
          <button class="btn btn-danger" type="submit">Continue</button>
        </form>
      </Card>
      <Card title="Block an email address">
        <form method="post" action="/admin/blocked/email">
          <input type="hidden" name="next" value="/admin/blocked" />
          <Field id="block-email" label="Email address" required hint="Compared case-insensitively, so a new GitHub account cannot reuse it.">
            <input type="email" id="block-email" name="email" required maxlength={254} {...describe("block-email", true)} />
          </Field>
          <BlockFields idPrefix="be" />
          <button class="btn btn-danger" type="submit">Block email</button>
        </form>
      </Card>
    </>
  );
};

export const BlockPreviewPage: FC<{ githubId: string; login: string; certs: ActiveCert[]; pending: number; alreadyBlocked: boolean; isStaffTarget: boolean }> = ({ githubId, login, certs, pending, alreadyBlocked, isStaffTarget }) => (
  <>
    <PageHead title="Block a developer" subtitle={<><strong>{login}</strong> <span class="muted mono">#{githubId}</span></>} />
    {isStaffTarget ? <Alert kind="warn"><p>This user has the staff or admin role. Change their role on the Users page before blocking them.</p></Alert> : null}
    {alreadyBlocked ? <Alert kind="info"><p>This developer is already blocked. Submitting again updates the reason and expiry.</p></Alert> : null}
    <Card title="Who is being blocked">
      <dl class="kv">
        <dt>Developer</dt><dd><a href={`/admin/developers/${githubId}`}>{login}</a> <span class="muted small mono">#{githubId}</span></dd>
        <dt>Pending requests</dt><dd>{pending} (denied with your reason when you block)</dd>
        <dt>Active certificates</dt><dd>{certs.length}</dd>
      </dl>
      <p>They will not be able to submit requests, verify email, resend codes or download certificates.</p>
    </Card>
    <Card title="Certificates that would be revoked if you tick the box">
      {certs.length ? (
        <Table headers={["Serial", "Handle", "Valid until"]} caption="Active certificates of this developer">
          {certs.map((c) => (
            <tr><td><code>{c.serial}</code></td><td><strong>{c.cn_handle}</strong></td><td class="nowrap">{fmtDate(c.not_after)}</td></tr>
          ))}
        </Table>
      ) : (
        <p class="muted">This developer has no active certificates.</p>
      )}
    </Card>
    <Card title="Block">
      <form method="post" action="/admin/blocked/developer">
        <input type="hidden" name="next" value="/admin/blocked" />
        <input type="hidden" name="github_id" value={githubId} />
        <BlockFields idPrefix="bd" />
        <div class="check">
          <input type="checkbox" id="bd-revoke" name="revoke_certs" value="1" />
          <div>
            <label for="bd-revoke">Also revoke all {certs.length} of their active certificates</label>
            <p class="hint">Off by default. Revocation goes through the normal per-staff-CA CRLs; loaders refuse the signed DLLs after CRLs refresh (up to 24 hours).</p>
          </div>
        </div>
        <button class="btn btn-danger" type="submit" disabled={isStaffTarget}>Block developer</button>
        <a class="btn btn-ghost" href="/admin/blocked">Cancel</a>
      </form>
    </Card>
  </>
);

export interface DeveloperRequestRow { id: string; cn_handle: string; status: string; email: string; created_at: string }
export interface DeveloperCertRow { serial: string; cn_handle: string; not_after: string; status: string; staff_ca_serial: string | null }

export const DeveloperAdminPage: FC<{
  githubId: string; login: string; role: string; block: BlockedDeveloperRow | null; blockLive: boolean;
  requests: DeveloperRequestRow[]; certs: DeveloperCertRow[];
}> = ({ githubId, login, role, block, blockLive, requests, certs }) => (
  <>
    <PageHead title={`Developer: ${login}`} subtitle={<>Numeric GitHub id <span class="mono">{githubId}</span> &middot; role {role}</>}>
      {blockLive ? <span class="badge badge-revoked">blocked</span> : null}
    </PageHead>
    <Card title="Summary">
      <dl class="kv">
        <dt>GitHub login</dt><dd>{login}</dd>
        <dt>Numeric GitHub id</dt><dd class="mono">{githubId}</dd>
        <dt>Role</dt><dd>{role}</dd>
        <dt>Requests / certificates</dt><dd>{requests.length} / {certs.length}</dd>
        <dt>Block status</dt>
        <dd>
          {block && blockLive ? (
            <>
              <span class="badge badge-revoked">blocked</span> by {block.blocked_by_login} on {fmtDate(block.blocked_at)}: {block.reason}
              {block.expires_at ? ` (until ${fmtDate(block.expires_at)})` : ""}
            </>
          ) : (
            "Not blocked"
          )}
        </dd>
      </dl>
    </Card>
    <Card title="Requests">
      {requests.length ? (
        <Table headers={["Handle", "Status", "Email", "Submitted", ""]} caption="Requests">
          {requests.map((r) => (
            <tr>
              <td><strong>{r.cn_handle}</strong></td>
              <td><StatusBadge status={r.status} /></td>
              <td class="mono">{r.email}</td>
              <td class="nowrap">{fmtDate(r.created_at)}</td>
              <td><a class="btn btn-ghost btn-sm" href={`/admin/requests/${r.id}`}>Open</a></td>
            </tr>
          ))}
        </Table>
      ) : <p class="muted">No requests.</p>}
    </Card>
    <Card title="Certificates">
      {certs.length ? (
        <Table headers={["Serial", "Handle", "Valid until", "Status"]} caption="Certificates">
          {certs.map((c) => (
            <tr>
              <td><code>{c.serial}</code></td><td><strong>{c.cn_handle}</strong></td><td class="nowrap">{fmtDate(c.not_after)}</td>
              <td><StatusBadge status={c.status} /></td>
            </tr>
          ))}
        </Table>
      ) : <p class="muted">No certificates.</p>}
    </Card>
    <Card title="Actions">
      {blockLive ? (
        <form method="post" action="/admin/blocked/developer/unblock">
          <input type="hidden" name="next" value={`/admin/developers/${githubId}`} />
          <input type="hidden" name="github_id" value={githubId} />
          <p>This developer is blocked. Unblocking lets them submit requests and download certificates again; revoked certificates stay revoked.</p>
          <button class="btn btn-secondary" type="submit">Unblock</button>
        </form>
      ) : (
        <>
          <p>Blocking stops them submitting requests, verifying email and downloading certificates. You choose on the next page whether to revoke their active certificates.</p>
          <a class="btn btn-danger" href={`/admin/blocked/preview?github_id=${githubId}`}>Block developer</a>
        </>
      )}
    </Card>
  </>
);
