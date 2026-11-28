import type { Child, FC } from "hono/jsx";
import { Alert, Card, describe, EmptyState, Field, fmtDate, PageHead, StatusBadge, Table } from "./components";


export interface MyRequest { id: string; cn_handle: string; status: string; email_verified: number; created_at: string; reviewed_at: string | null }
export interface MyCert { serial: string; not_before: string; not_after: string; status: string; cert_request_id: string }
export interface CertDetail {
  serial: string; status: string; not_before: string; not_after: string; cn_handle: string; staff_ca_serial: string | null; staff_login: string | null;
  cert_request_id: string; revoke_reason: string | null; revoked_at: string | null;
}

const Steps: FC = () => (
  <ol class="steps">
    <li>
      <strong>Create your key and CSR on your own machine</strong>
      <span class="muted">Run the Memoria CLI <code>csr</code> command. The private key never leaves your computer; the CSR contains only your public key.</span>
    </li>
    <li>
      <strong>Submit the CSR here</strong>
      <span class="muted">Upload the CSR file, choose a public handle, and add a source sample so staff can vet the mod.</span>
    </li>
    <li>
      <strong>Verify your email</strong>
      <span class="muted">Enter the 6-digit code we send you.</span>
    </li>
    <li>
      <strong>Staff review</strong>
      <span class="muted">A staff member approves or denies the request. You can follow its status on this site.</span>
    </li>
    <li>
      <strong>Download and install</strong>
      <span class="muted">Download the certificate and run <code>accept --file</code> in the CLI. It is checked against the Memoria Root and matched to your key.</span>
    </li>
  </ol>
);

export const DashboardPage: FC<{ login: string; requests: MyRequest[]; certs: MyCert[] }> = ({ login, requests, certs }) => (
  <>
    <PageHead title="Developer dashboard" subtitle={<>Signed in as <strong>{login}</strong>. Your requests and certificates are listed here.</>}>
      <a class="btn" href="/developer/request">Request a certificate</a>
    </PageHead>
    <Card title="My certificates">
      {certs.length ? (
        <Table headers={["Serial", "Valid until", "Status", ""]} caption="My certificates">
          {certs.map((c) => (
            <tr>
              <td><a href={`/developer/certificates/${c.serial}`}><code>{c.serial}</code></a></td>
              <td class="nowrap">{fmtDate(c.not_after)}</td>
              <td><StatusBadge status={c.status} /></td>
              <td>
                <div class="inline-form">
                  <a class="btn btn-secondary btn-sm" href={`/developer/certificates/${c.serial}/download`}>Download</a>
                  <a class="btn btn-ghost btn-sm" href={`/developer/certificates/${c.serial}`}>Details</a>
                  {c.status === "active" ? <a class="btn btn-danger btn-sm" href={`/developer/certificates/${c.serial}/revoke`}>Revoke this certificate</a> : null}
                </div>
              </td>
            </tr>
          ))}
        </Table>
      ) : (
        <EmptyState title="No certificates yet">
          <p>Approved requests produce a certificate you can download here.</p>
        </EmptyState>
      )}
    </Card>
    <Card title="My requests">
      {requests.length ? (
        <Table headers={["Handle", "Status", "Email", "Submitted", ""]} caption="My certificate requests">
          {requests.map((r) => (
            <tr>
              <td><strong>{r.cn_handle}</strong></td>
              <td><StatusBadge status={r.status} /></td>
              <td>{r.email_verified ? <StatusBadge status="verified" /> : <a href={`/developer/requests/${r.id}/verify`}>Verify now</a>}</td>
              <td class="nowrap">{fmtDate(r.created_at)}</td>
              <td><a class="btn btn-ghost btn-sm" href={`/developer/requests/${r.id}`}>Open</a></td>
            </tr>
          ))}
        </Table>
      ) : (
        <EmptyState title="No requests yet">
          <p>Create a CSR with the CLI, then <a href="/developer/request">submit your first request</a>.</p>
        </EmptyState>
      )}
    </Card>
    <Card title="How it works">
      <Steps />
    </Card>
  </>
);

export interface RequestFormValues {
  handle?: string; email?: string; org?: string; nexus?: string; github?: string; discord?: string; csrPem?: string; emailInCert?: string;
}

export const RequestFormPage: FC<{ values: RequestFormValues; errors: Record<string, string>; formError?: string | null; siteKey: string }> = ({ values, errors, formError, siteKey }) => {
  const f = (id: string, label: string, opts: { required?: boolean; hint?: Child; type?: string; placeholder?: string; autocomplete?: string; maxlength?: number } = {}) => (
    <Field id={id} label={label} required={opts.required} hint={opts.hint} error={errors[id]}>
      <input
        type={opts.type ?? "text"} id={id} name={id} value={(values as Record<string, string | undefined>)[id] ?? ""} required={opts.required}
        placeholder={opts.placeholder} autocomplete={opts.autocomplete} maxlength={opts.type === "email" ? 254 : opts.maxlength ?? 64}
        {...describe(id, !!opts.hint, errors[id])}
      />
    </Field>
  );
  return (
    <>
      <PageHead title="Request a certificate" subtitle="Two steps: create the CSR locally, then submit it here." />
      <Card title="Step 1: create your key and CSR locally">
        <p>On your own machine, in PowerShell, run the Memoria CLI:</p>
        <pre><code>{"Memoria.Signing.Cli.exe csr"}</code></pre>
        <p>
          It creates your private key (or reuses the existing one) and writes a CSR to{" "}
          <code>$env:USERPROFILE\memoria.compiler.cert\memoria.csr.pem</code>. It prints the exact path. No network is used.
        </p>
        <Alert kind="warn">
          <p>
            <strong>Never upload or paste a private key.</strong> This site only ever needs the CSR (it contains your public key). A submission containing
            <code>PRIVATE KEY</code> is rejected and not stored.
          </p>
        </Alert>
        <p class="muted small">
          In this repo the CLI is built to <code>Memoria.Signing.Cli\bin\Debug\net48\Memoria.Signing.Cli.exe</code> (the manual-test guide calls it <code>$cli</code>).
        </p>
      </Card>
      <Card title="Step 2: submit the request">
        {formError ? (
          <div class="alert alert-danger" role="alert"><div><p>{formError}</p></div></div>
        ) : null}
        <form method="post" action="/developer/request" enctype="multipart/form-data">
          <fieldset>
            <legend>Your CSR</legend>
            <Field id="csrFile" label="CSR file" hint="The memoria.csr.pem file from step 1." error={errors.csrFile}>
              <input type="file" id="csrFile" name="csrFile" accept=".pem,.csr,.txt" {...describe("csrFile", true, errors.csrFile)} />
            </Field>
            <Field id="csrPem" label="...or paste the CSR text" hint="Starts with -----BEGIN CERTIFICATE REQUEST-----" error={errors.csrPem}>
              <textarea id="csrPem" name="csrPem" class="mono" spellcheck={false} {...describe("csrPem", true, errors.csrPem)}>{values.csrPem ?? ""}</textarea>
            </Field>
          </fieldset>
          <fieldset>
            <legend>About you</legend>
            {f("handle", "Handle", { required: true, maxlength: 30, hint: "Your public pseudonym (max 30 characters). The certificate is named \"Memoria Developer Certificate for <handle>\". Not your legal name.", autocomplete: "nickname" })}
            {f("email", "Email", { required: true, type: "email", hint: "We send a verification code here and keep it on the server. It is only put in the certificate if you tick the box below.", autocomplete: "email" })}
            {f("org", "Organisation (optional)", { autocomplete: "organization" })}
            {f("nexus", "Nexus Mods handle (optional)")}
            {f("github", "GitHub handle (optional)")}
            {f("discord", "Discord handle (optional)")}
          </fieldset>
          <fieldset>
            <legend>Source sample</legend>
            <Field
              id="sample" label="Source sample (zip or source files)" required
              hint="One-time upload so staff can check the mod for malware. Max 5 MB; zip several files together. Visible to staff only, never public."
              error={errors.sample}
            >
              <input type="file" id="sample" name="sample" required {...describe("sample", true, errors.sample)} />
            </Field>
          </fieldset>
          <fieldset>
            <legend>Email in the certificate</legend>
            <div class="check">
              <input type="checkbox" id="emailInCert" name="emailInCert" value="1" checked={values.emailInCert === "1"} aria-describedby="emailInCert-hint" />
              <div>
                <label for="emailInCert">Put my email address in the certificate (optional)</label>
                <p class="hint" id="emailInCert-hint">
                  Off by default. The certificate is embedded in every DLL you sign and is public, so anyone who downloads your mod can read it. Your email is
                  always verified and stored on the server; it only appears in the certificate if you tick this box.
                </p>
              </div>
            </div>
          </fieldset>
          <Field id="turnstile" label="Verification" error={errors.turnstile}>
            <div class="turnstile-box">
              <div class="cf-turnstile" data-sitekey={siteKey}></div>
            </div>
            <p class="hint" id="turnstile-hint">A short Cloudflare Turnstile check to keep automated sign-ups out.</p>
          </Field>
          <div class="actions">
            <button class="btn btn-lg" type="submit">Submit request</button>
            <a class="btn btn-ghost" href="/developer">Cancel</a>
          </div>
        </form>
      </Card>
    </>
  );
};

export const VerifyPage: FC<{ id: string; email: string; error?: string | null; resendError?: string | null; verified: boolean }> = ({ id, email, error, resendError, verified }) => (
  <>
    <PageHead title="Verify your email" subtitle={<>We sent a 6-digit code to <strong>{email}</strong>. It expires in 15 minutes.</>} />
    {verified ? (
      <Card>
        <p><StatusBadge status="verified" label="Email verified" /></p>
        <p>Nothing more to do here. Staff will review the request.</p>
        <a class="btn" href={`/developer/requests/${id}`}>View request</a>
      </Card>
    ) : (
      <>
        <Card title="What happens now">
          <p>
            We emailed a 6-digit verification code to <strong>{email}</strong>. It expires in 15 minutes. Staff cannot approve your request until the address is verified.
          </p>
        </Card>
        <Card title="Enter the code">
          <form method="post" action={`/developer/requests/${id}/verify`}>
            <Field id="code" label="Verification code" required error={error} hint="Six digits.">
              <input
                class="code-input" type="text" id="code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength={6} autocomplete="one-time-code" required
                {...describe("code", true, error)}
              />
            </Field>
            <button class="btn" type="submit">Verify email</button>
          </form>
        </Card>
        <Card title="No email yet?">
          {resendError ? <Alert kind="danger"><p>{resendError}</p></Alert> : null}
          <p class="muted">Check your spam folder. You can ask for a new code once a minute, up to 5 per hour.</p>
          <form method="post" action={`/developer/requests/${id}/resend`}>
            <button class="btn btn-secondary" type="submit">Resend the code</button>
          </form>
        </Card>
      </>
    )}
  </>
);

export interface RequestDetail {
  id: string; cn_handle: string; org: string | null; email: string; email_verified: number; nexus_handle: string | null;
  github_handle: string | null; discord_handle: string | null; status: string; review_reason: string | null;
  created_at: string; reviewed_at: string | null; has_sample: boolean; email_in_cert?: number;
}

export const RequestDetailPage: FC<{ r: RequestDetail; fingerprint: string | null; cert: MyCert | null }> = ({ r, fingerprint, cert }) => (
  <>
    <PageHead title={`Request: ${r.cn_handle}`} subtitle={<>Submitted {fmtDate(r.created_at)}</>}>
      <StatusBadge status={r.status} />
    </PageHead>
    {r.status === "pending" && !r.email_verified ? (
      <Alert kind="warn">
        <p>Your email address is not verified yet, so staff cannot approve this request. <a href={`/developer/requests/${r.id}/verify`}>Enter the code</a>.</p>
      </Alert>
    ) : null}
    {r.status === "pending" && r.email_verified ? (
      <Alert kind="info"><p>Email verified. The request is waiting for staff review. This page shows the result as soon as there is one.</p></Alert>
    ) : null}
    {r.status === "denied" ? (
      <Alert kind="danger"><p><strong>Denied.</strong> Reason: {r.review_reason ?? "no reason given"}</p></Alert>
    ) : null}
    <Card title="Details">
      <dl class="kv">
        <dt>Request id</dt><dd><code>{r.id}</code></dd>
        <dt>Handle</dt><dd>{r.cn_handle}</dd>
        <dt>Email</dt><dd>{r.email} {r.email_verified ? <StatusBadge status="verified" /> : <StatusBadge status="unverified" label="not verified" />}</dd>
        <dt>Email in certificate</dt><dd>{r.email_in_cert ? "Yes (you opted in; it is public)" : "No"}</dd>
        <dt>Organisation</dt><dd>{r.org ?? "-"}</dd>
        <dt>Nexus / GitHub / Discord</dt><dd>{[r.nexus_handle, r.github_handle, r.discord_handle].map((x) => x ?? "-").join(" / ")}</dd>
        <dt>Public key fingerprint</dt><dd class="hash">{fingerprint ?? "unavailable"}</dd>
        <dt>Source sample</dt><dd>{r.has_sample ? "Uploaded (visible to staff only)" : "None"}</dd>
        <dt>Reviewed</dt><dd>{fmtDate(r.reviewed_at)}</dd>
      </dl>
    </Card>
    {r.status === "approved" && cert ? (
      <>
        <Card title="Your certificate">
          <dl class="kv">
            <dt>Serial</dt><dd><code>{cert.serial}</code> <StatusBadge status={cert.status} /></dd>
            <dt>Valid until</dt><dd>{fmtDate(cert.not_after)}</dd>
            <dt>Chain</dt><dd>Your certificate &larr; Staff CA &larr; Issuing CA &larr; Memoria Root</dd>
          </dl>
          <WindowsNote />
        </Card>
        <Card title="Download and install">
          <div class="actions">
            <a class="btn btn-ok" href={`/developer/certificates/${cert.serial}/download`}>Download certificate (full chain, PEM)</a>
            <a class="btn btn-secondary" href={`/developer/certificates/${cert.serial}/download.p7b`}>Download .p7b (for the Windows viewer)</a>
            <a class="btn btn-ghost" href={`/developer/certificates/${cert.serial}`}>Details</a>
          </div>
          <h3 class="muted">Install it on your machine</h3>
          <p>After downloading, run this in PowerShell. It verifies the certificate against the embedded Root, checks it matches your local key, and installs it.</p>
          <pre><code>{`& $cli accept --file "$HOME\\Downloads\\memoria-${cert.serial}.crt"`}</code></pre>
          <p class="muted small">Your private key stays on this machine; the downloaded file only contains public certificates.</p>
        </Card>
        {cert.status === "active" ? (
          <Card title="Revoke this certificate">
            <p>Only do this if you think your key is compromised or you no longer need the certificate. It is permanent.</p>
            <a class="btn btn-danger" href={`/developer/certificates/${cert.serial}/revoke`}>Revoke this certificate</a>
          </Card>
        ) : null}
      </>
    ) : null}
  </>
);

/** Why Windows shows the full path but marks the Root as untrusted. */
export const WindowsNote: FC = () => (
  <Alert kind="info">
    <p>
      <strong>What Windows will show.</strong> Open the <code>.p7b</code> (or the downloaded <code>.crt</code>) and the Certification Path tab shows the whole chain:
      your certificate, the Staff CA, the Issuing CA and the Memoria Root. Windows will mark the Root as <em>not trusted</em>. That is by design: Memoria&apos;s own verifier,
      not Windows, decides what to trust, and the Memoria Root is never installed into the Windows certificate store. Do not install it there.
    </p>
  </Alert>
);

export const CertificateDetailPage: FC<{ cert: CertDetail }> = ({ cert }) => (
  <>
    <PageHead title="Certificate" subtitle={<>Serial <code>{cert.serial}</code></>}>
      <StatusBadge status={cert.status} />
    </PageHead>
    {cert.status === "revoked" ? (
      <Alert kind="danger">
        <p>
          <strong>Revoked</strong> {cert.revoked_at ? `on ${fmtDate(cert.revoked_at)}` : ""}. Reason: {cert.revoke_reason ?? "unspecified"}. Every DLL signed with it is refused by loaders once
          their revocation lists refresh (up to 24 hours). To sign again you need a new key (<code>csr --new-key</code>), a new CSR and staff approval.
        </p>
      </Alert>
    ) : null}
    <Card title="Details">
      <dl class="kv">
        <dt>Handle</dt><dd>{cert.cn_handle}</dd>
        <dt>Name on certificate</dt><dd>Memoria Developer Certificate for {cert.cn_handle}</dd>
        <dt>Valid</dt><dd>{fmtDate(cert.not_before)} to {fmtDate(cert.not_after)}</dd>
        <dt>Request</dt><dd><a href={`/developer/requests/${cert.cert_request_id}`}>Open request</a></dd>
      </dl>
    </Card>
    <Card title="Chain of trust">
      <dl class="kv">
        <dt>Issued by</dt><dd>{cert.staff_login ? <>Memoria Staff CA for {cert.staff_login}</> : "unknown"} <span class="muted small mono">{cert.staff_ca_serial ?? ""}</span></dd>
        <dt>Chain</dt><dd>Your certificate &larr; Staff CA &larr; Issuing CA &larr; Memoria Root</dd>
      </dl>
      <WindowsNote />
    </Card>
    <Card title="Download and install">
      <div class="actions">
        <a class="btn btn-secondary" href={`/developer/certificates/${cert.serial}/download`}>Download (full chain, PEM)</a>
        <a class="btn btn-secondary" href={`/developer/certificates/${cert.serial}/download.p7b`}>Download .p7b</a>
      </div>
      <p>After downloading, run this in PowerShell:</p>
      <pre><code>{`& $cli accept --file "$HOME\\Downloads\\memoria-${cert.serial}.crt"`}</code></pre>
    </Card>
    {cert.status === "active" ? (
      <Card title="Revoke this certificate">
        <p>Only do this if you think your key is compromised or you no longer need the certificate. It is permanent.</p>
        <a class="btn btn-danger" href={`/developer/certificates/${cert.serial}/revoke`}>Revoke this certificate</a>
      </Card>
    ) : null}
  </>
);

const REASON_TEXT: Record<string, string> = {
  keyCompromise: "Key compromise: my private key may have been exposed or stolen",
  superseded: "Superseded: I replaced this certificate with a new key",
  cessationOfOperation: "Cessation of operation: I no longer publish mods",
};

export const RevokeConfirmPage: FC<{ serial: string; handle: string; reasons: readonly string[] }> = ({ serial, handle, reasons }) => (
  <>
    <PageHead title="Revoke this certificate" subtitle={<>{handle} &middot; serial <code>{serial}</code></>} />
    <Alert kind="danger">
      <p><strong>This is permanent and cannot be undone.</strong></p>
      <ul>
        <li>Every DLL signed with this certificate will be refused by Memoria loaders once their revocation lists refresh (up to 24 hours).</li>
        <li>You will need a new key, a new CSR and staff approval before you can sign again.</li>
        <li>If you choose key compromise, the old key can never be certified again. Create a new one with <code>csr --new-key</code>.</li>
      </ul>
    </Alert>
    <Card title="Confirm">
      <form method="post" action={`/developer/certificates/${serial}/revoke`}>
        <fieldset>
          <legend>Reason</legend>
          {reasons.map((r, i) => (
            <div class="check">
              <input type="radio" id={`reason-${r}`} name="reason" value={r} checked={i === 0} />
              <div><label for={`reason-${r}`}>{REASON_TEXT[r] ?? r}</label></div>
            </div>
          ))}
        </fieldset>
        <Field id="note" label="Note (optional)" hint="Stored with the revocation and visible to staff.">
          <input type="text" id="note" name="note" maxlength={500} {...describe("note", true)} />
        </Field>
        <div class="actions">
          <button class="btn btn-danger" type="submit">Revoke permanently</button>
          <a class="btn btn-ghost" href={`/developer/certificates/${serial}`}>Cancel</a>
        </div>
      </form>
    </Card>
  </>
);
