import { Hono } from "hono";
import type { Context } from "hono";
import type { AppEnv } from "./app";
import { currentToken, sameOriginOrThrow } from "./auth";
import { assertNotBlocked, assertRequestNotBlocked } from "./blocks";
import { getIssuingCertPem, getRootCertPem, pemToDer } from "./crl";
import { csrDisplay } from "./csr";
import { buildP7b } from "./pkcs7";
import { loadCertForOwner, selfRevoke, SELF_REVOKE_REASONS } from "./selfrevoke";
import {
  certificateBundle, createRequest, MAX_SAMPLE_BYTES, parseRequestFields, sendCode, verifyCode,
  type RequestFields,
} from "./requests";
import { verifyTurnstile } from "./turnstile";
import { sessionTokenResponse } from "./ui/authpages";
import {
  CertificateDetailPage, DashboardPage, RequestDetailPage, RequestFormPage, RevokeConfirmPage, VerifyPage,
  type CertDetail, type MyCert, type MyRequest, type RequestDetail, type RequestFormValues,
} from "./ui/developer";
import { view } from "./ui/view";
import { flashCookie, HttpError, isFormPost, json, readBody, wantsHtml } from "./util";

export const developer = new Hono<AppEnv>();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SERIAL_RE = /^[0-9A-Fa-f]{2,40}$/;
const RESEND_COOLDOWN = 60; // seconds (also the KV minimum TTL)
const RESEND_PER_HOUR = 5;
const MAX_CSR_BYTES = 64 * 1024;
const NAV = { section: "developer" } as const;

// Everything under /developer needs a GitHub session. Browsers are sent to the real GitHub sign-in; API clients get JSON 401.
developer.use("*", async (c, next) => {
  const req = c.req.raw;
  if (!c.get("session")) {
    if (wantsHtml(req)) return new Response(null, { status: 302, headers: { location: "/auth/github/login?mode=developer" } });
    throw new HttpError(401, "Login required (GitHub).");
  }
  if (req.method !== "GET" && req.method !== "HEAD") sameOriginOrThrow(req);
  await next();
});

const redirect = (location: string, flash?: { kind: "success" | "info" | "error"; message: string }) =>
  new Response(null, {
    status: 303,
    headers: { location, "cache-control": "no-store", ...(flash ? { "set-cookie": flashCookie(flash.kind, flash.message) } : {}) },
  });

function uuid(c: Context<AppEnv>): string {
  const id = c.req.param("id") ?? "";
  if (!UUID_RE.test(id)) throw new HttpError(404, "Not found.");
  return id;
}

interface OwnRow extends RequestDetail { csr_pem: string; source_sample_ref: string | null; developer_id: string }

/** Loads a request only if the signed-in developer owns it; anything else is a 404 (no existence leak). */
async function ownRequest(c: Context<AppEnv>, id: string): Promise<OwnRow> {
  const row = await c.env.DB.prepare(
    `SELECT id, csr_pem, cn_handle, org, email, email_verified, email_in_cert, nexus_handle, github_handle, discord_handle, source_sample_ref, status,
            review_reason, created_at, reviewed_at, developer_id
       FROM cert_requests WHERE id = ?1 AND developer_id = ?2`,
  ).bind(id, c.get("session")!.githubId).first<OwnRow>();
  if (!row) throw new HttpError(404, "Request not found.");
  return { ...row, has_sample: !!row.source_sample_ref };
}

const myCerts = async (c: Context<AppEnv>) =>
  (await c.env.DB.prepare(
    "SELECT serial, not_before, not_after, status, cert_request_id FROM certificates WHERE developer_id = ?1 ORDER BY not_before DESC",
  ).bind(c.get("session")!.githubId).all<MyCert>()).results;

developer.get("/", async (c) => {
  const requests = (await c.env.DB.prepare(
    "SELECT id, cn_handle, status, email_verified, created_at, reviewed_at FROM cert_requests WHERE developer_id = ?1 ORDER BY created_at DESC",
  ).bind(c.get("session")!.githubId).all<MyRequest>()).results;
  return view(c, { title: "Developer dashboard", active: "/developer", ...NAV },
    <DashboardPage login={c.get("session")!.login} requests={requests} certs={await myCerts(c)} />);
});

developer.get("/request", (c) =>
  view(c, { title: "Request a certificate", active: "/developer/request", turnstile: true, ...NAV }, <RequestFormPage values={{}} errors={{}} siteKey={c.env.TURNSTILE_SITE_KEY} />));

const privateKeyWarning =
  "That text contains a PRIVATE KEY. Never upload or paste a private key: nothing was stored. Only the CSR (public key) is needed. " +
  "If this private key was ever shared, treat it as compromised and create a new one with the CLI.";

developer.post("/request", async (c) => {
  const req = c.req.raw;
  const session = c.get("session")!;
  const render = (status: number, values: RequestFormValues, errors: Record<string, string>, formError?: string) =>
    view(c, { title: "Request a certificate", active: "/developer/request", turnstile: true, status, ...NAV },
      <RequestFormPage values={values} errors={errors} formError={formError} siteKey={c.env.TURNSTILE_SITE_KEY} />);

  // Cheap size guard before the body is buffered (the real per-file limit is checked again below).
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MAX_SAMPLE_BYTES + 512 * 1024)
    return render(413, {}, { sample: "The upload is too large. The source sample may be at most 5 MB." });

  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return render(400, {}, {}, "The form could not be read. Please try again.");
  }
  const str = (k: string) => (typeof form.get(k) === "string" ? (form.get(k) as string) : "");
  const values: RequestFormValues = {
    handle: str("handle"), email: str("email"), org: str("org"), nexus: str("nexus"), github: str("github"), discord: str("discord"),
    emailInCert: str("emailInCert"),
  };

  // CSR text: an uploaded file wins over pasted text.
  const csrFile = form.get("csrFile");
  let csrText = str("csrPem");
  if (csrFile && typeof csrFile !== "string" && csrFile.size > 0) {
    if (csrFile.size > MAX_CSR_BYTES) return render(400, values, { csrFile: "That file is too large to be a CSR." });
    csrText = await csrFile.text();
  }
  // A private key must never be accepted, stored or echoed back.
  if (/PRIVATE KEY/i.test(csrText) || /PRIVATE KEY/i.test(str("csrPem"))) return render(400, values, { csrPem: privateKeyWarning });
  values.csrPem = csrText;

  const { values: fields, errors } = parseRequestFields({ ...values, csrPem: csrText });
  if (errors.csrPem) errors.csrPem = "Choose your CSR file or paste its text (see step 1).";
  else if (!/-----BEGIN (NEW )?CERTIFICATE REQUEST-----/.test(csrText)) errors.csrPem = "That is not a PEM certificate request (it must start with -----BEGIN CERTIFICATE REQUEST-----).";
  const sample = form.get("sample");
  let upload: { name: string; bytes: ArrayBuffer } | undefined;
  if (!sample || typeof sample === "string" || (sample.size === 0 && !sample.name)) errors.sample = "A source sample is required so staff can vet your mod.";
  else if (sample.size === 0) errors.sample = "The source sample file is empty.";
  else if (sample.size > MAX_SAMPLE_BYTES) errors.sample = "The source sample is too large. The limit is 5 MB; zip your files or send a smaller sample.";
  if (Object.keys(errors).length || !fields) return render(sample && typeof sample !== "string" && sample.size > MAX_SAMPLE_BYTES ? 413 : 400, values, errors, "Please fix the highlighted fields. (Choose the source sample file again if you had selected one.)");

  try {
    await verifyTurnstile(c.env, str("cf-turnstile-response"), req.headers.get("cf-connecting-ip"));
  } catch (e) {
    if (!(e instanceof HttpError)) throw e;
    return render(e.status === 400 ? 400 : 403, values, { turnstile: e.status === 400 ? "Please complete the verification challenge." : "Turnstile verification failed. Please try again." },
      "The verification challenge was not passed. (Choose the source sample file again if you had selected one.)");
  }

  upload = { name: (sample as File).name, bytes: await (sample as File).arrayBuffer() };
  let id: string;
  try {
    id = await createRequest(c.env, session, fields as RequestFields, null, upload);
  } catch (e) {
    if (e instanceof HttpError && (e.status === 403 || e.status === 409)) return render(e.status, values, {}, e.message);
    if (e instanceof HttpError && e.status < 500) return render(e.status, values, { csrPem: `The CSR was rejected: ${e.message}` }, "The CSR could not be validated.");
    throw e;
  }
  return redirect(`/developer/requests/${id}/verify`, { kind: "info", message: `Request created. We emailed a 6-digit code to ${fields.email}.` });
});

developer.get("/requests/:id", async (c) => {
  const id = uuid(c);
  const r = await ownRequest(c, id);
  const csr = await csrDisplay(r.csr_pem);
  const cert = (await c.env.DB.prepare(
    "SELECT serial, not_before, not_after, status, cert_request_id FROM certificates WHERE cert_request_id = ?1 ORDER BY not_before DESC LIMIT 1",
  ).bind(id).first<MyCert>()) ?? null;
  return view(c, { title: `Request ${r.cn_handle}`, active: "/developer", ...NAV }, <RequestDetailPage r={r} fingerprint={csr?.fingerprint ?? null} cert={cert} />);
});

developer.get("/requests/:id/verify", async (c) => {
  const r = await ownRequest(c, uuid(c));
  return view(c, { title: "Verify your email", active: "/developer", ...NAV }, <VerifyPage id={r.id} email={r.email} verified={!!r.email_verified} />);
});

developer.post("/requests/:id/verify", async (c) => {
  const r = await ownRequest(c, uuid(c));
  await assertRequestNotBlocked(c.env, r.id);
  const form = await c.req.raw.formData().catch(() => null);
  try {
    await verifyCode(c.env, r.id, form?.get("code"));
  } catch (e) {
    if (!(e instanceof HttpError) || e.status >= 500) throw e;
    return view(c, { title: "Verify your email", active: "/developer", status: e.status, ...NAV }, <VerifyPage id={r.id} email={r.email} verified={false} error={e.message} />);
  }
  return redirect(`/developer/requests/${r.id}`, { kind: "success", message: "Email verified. The request now waits for staff review." });
});

developer.post("/requests/:id/resend", async (c) => {
  const r = await ownRequest(c, uuid(c));
  await assertRequestNotBlocked(c.env, r.id);
  if (r.email_verified) return redirect(`/developer/requests/${r.id}`, { kind: "info", message: "Your email is already verified." });
  const refuse = (message: string) =>
    view(c, { title: "Verify your email", active: "/developer", status: 429, ...NAV }, <VerifyPage id={r.id} email={r.email} verified={false} resendError={message} />);
  if (await c.env.KV.get(`resend:${r.id}`)) return refuse("A code was sent a moment ago. Please wait a minute before asking for another.");
  const count = Number((await c.env.KV.get(`resendcount:${r.id}`)) ?? "0");
  if (count >= RESEND_PER_HOUR) return refuse("Too many codes were requested. Try again in an hour.");
  await c.env.KV.put(`resend:${r.id}`, "1", { expirationTtl: RESEND_COOLDOWN });
  await c.env.KV.put(`resendcount:${r.id}`, String(count + 1), { expirationTtl: 3600 });
  await sendCode(c.env, r.id, r.email);
  return redirect(`/developer/requests/${r.id}/verify`, { kind: "info", message: `A new code was sent to ${r.email}.` });
});

interface OwnCertRow {
  serial: string; cert_pem: string; status: string; not_before: string; not_after: string; cert_request_id: string; staff_ca_serial: string | null;
  staff_pem: string | null; staff_login: string | null; email: string; cn_handle: string; reason: string | null; revoked_at: string | null;
}

/** The signed-in developer's own certificate plus its issuing staff CA, or 404. Downloads are refused (403) while the developer or email is blocked. */
async function ownCert(c: Context<AppEnv>, rawSerial: string, opts: { allowBlocked?: boolean } = {}): Promise<OwnCertRow> {
  const serial = rawSerial.toUpperCase();
  if (!SERIAL_RE.test(serial)) throw new HttpError(404, "Certificate not found.");
  const row = await c.env.DB.prepare(
    `SELECT c.serial, c.cert_pem, c.status, c.not_before, c.not_after, c.cert_request_id, c.staff_ca_serial, s.cert_pem AS staff_pem, s.login_snapshot AS staff_login,
            r.email, r.cn_handle, v.reason, v.revoked_at
       FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id LEFT JOIN staff_cas s ON s.serial = c.staff_ca_serial
       LEFT JOIN revocations v ON v.serial = c.serial
      WHERE c.serial = ?1 AND c.developer_id = ?2`,
  ).bind(serial, c.get("session")!.githubId).first<OwnCertRow>();
  if (!row) throw new HttpError(404, "Certificate not found.");
  if (!opts.allowBlocked) await assertNotBlocked(c.env, c.get("session")!.githubId, row.email);
  return row;
}

const chainPems = (row: OwnCertRow) => {
  if (!row.staff_pem) throw new HttpError(404, "This certificate has no staff CA chain (it predates the 4-tier PKI). Request a new certificate.");
  return { certs: [row.cert_pem, row.staff_pem, getIssuingCertPem()], root: getRootCertPem() };
};

function sendBundle(row: OwnCertRow): Response {
  const { certs } = chainPems(row);
  return new Response(certs.map((p) => p.trim()).join("\n") + "\n", {
    headers: {
      "content-type": "application/x-pem-file",
      "content-disposition": `attachment; filename="memoria-${row.serial}.crt"`,
      "cache-control": "no-store",
    },
  });
}

/** PKCS#7 certs-only: author, staff CA, Issuing CA and the Root, so the Windows certificate viewer shows the whole path immediately. */
function sendP7b(row: OwnCertRow): Response {
  const { certs, root } = chainPems(row);
  return new Response(buildP7b([...certs, root].map(pemToDer)), {
    headers: {
      "content-type": "application/x-pkcs7-certificates",
      "content-disposition": `attachment; filename="memoria-${row.serial}.p7b"`,
      "cache-control": "no-store",
    },
  });
}

async function requestCertRow(c: Context<AppEnv>, requestId: string): Promise<OwnCertRow> {
  const r = await ownRequest(c, requestId);
  const hit = await c.env.DB.prepare(
    "SELECT serial FROM certificates WHERE cert_request_id = ?1 AND developer_id = ?2 ORDER BY (status = 'active') DESC, not_before DESC LIMIT 1",
  ).bind(r.id, c.get("session")!.githubId).first<{ serial: string }>();
  if (!hit) throw new HttpError(404, "Certificate not found.");
  return ownCert(c, hit.serial);
}

developer.get("/requests/:id/certificate", async (c) => sendBundle(await requestCertRow(c, uuid(c))));
developer.get("/requests/:id/certificate.p7b", async (c) => sendP7b(await requestCertRow(c, uuid(c))));
developer.get("/certificates/:serial/download", async (c) => sendBundle(await ownCert(c, c.req.param("serial") ?? "")));
developer.get("/certificates/:serial/download.p7b", async (c) => sendP7b(await ownCert(c, c.req.param("serial") ?? "")));

const certDetail = (row: OwnCertRow): CertDetail => ({
  serial: row.serial, status: row.status, not_before: row.not_before, not_after: row.not_after, cn_handle: row.cn_handle, staff_ca_serial: row.staff_ca_serial,
  staff_login: row.staff_login, cert_request_id: row.cert_request_id, revoke_reason: row.reason, revoked_at: row.revoked_at,
});

developer.get("/certificates/:serial", async (c) => {
  const row = await ownCert(c, c.req.param("serial") ?? "", { allowBlocked: true });
  return view(c, { title: `Certificate ${row.serial.slice(0, 8)}`, active: "/developer", ...NAV }, <CertificateDetailPage cert={certDetail(row)} />);
});

// ---- Self-revocation (works even for a blocked developer) ------------------------------------------------------------------------
developer.get("/certificates/:serial/revoke", async (c) => {
  const session = c.get("session")!;
  const own = await loadCertForOwner(c.env, c.req.param("serial") ?? "", session.githubId);
  if (own.status === "revoked") return redirect(`/developer/certificates/${own.serial}`, { kind: "info", message: "That certificate is already revoked." });
  return view(c, { title: "Revoke certificate", active: "/developer", ...NAV }, <RevokeConfirmPage serial={own.serial} handle={own.cn_handle} reasons={SELF_REVOKE_REASONS} />);
});

developer.post("/certificates/:serial/revoke", async (c) => {
  const req = c.req.raw;
  const session = c.get("session")!;
  const body = await readBody(req);
  const r = await selfRevoke(c.env, session, c.req.param("serial") ?? "", body.reason, body.note);
  if (!isFormPost(req)) return json({ serial: r.serial, status: "revoked", reasonCode: r.reasonCode });
  const next = r.reasonCode === "keyCompromise"
    ? "Certificate revoked. Because the key was compromised, create a NEW key with `csr --new-key` before requesting again."
    : "Certificate revoked. To sign again you need a new key and CSR, and staff approval.";
  return redirect(`/developer/certificates/${r.serial}`, { kind: "success", message: next });
});
// Manual override for the CLI's --session-token (shown only to the signed-in owner of the session).
developer.get("/session-token", (c) => {
  const token = currentToken(c.req.raw);
  if (!token) throw new HttpError(404, "Not found.");
  return sessionTokenResponse(c.get("user")!, token);
});
