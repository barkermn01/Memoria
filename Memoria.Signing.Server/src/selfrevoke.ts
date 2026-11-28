import type { Actor } from "./audit";
import { createEmailSender } from "./email";
import type { Env } from "./env";
import { revokeCerts } from "./revoke";
import { HttpError } from "./util";

/** The only reasons a developer may give (RFC 5280 reasonCode values that make sense for the holder of the key). */
export const SELF_REVOKE_REASONS = ["keyCompromise", "superseded", "cessationOfOperation"] as const;
export type SelfRevokeReason = (typeof SELF_REVOKE_REASONS)[number];

const SERIAL_RE = /^[0-9A-Fa-f]{2,40}$/;

export function parseSelfRevokeReason(v: unknown): SelfRevokeReason {
  if (v === undefined || v === null || v === "") return "keyCompromise";
  if (typeof v === "string" && (SELF_REVOKE_REASONS as readonly string[]).includes(v)) return v as SelfRevokeReason;
  throw new HttpError(400, `reason must be one of: ${SELF_REVOKE_REASONS.join(", ")}.`);
}

export interface OwnCert {
  serial: string; developer_id: string; status: string; email: string; cn_handle: string;
}

/** The certificate, only if it exists. Ownership is checked by the caller (403 for somebody else's certificate). */
export async function loadCertForOwner(env: Env, serial: string, githubId: string): Promise<OwnCert> {
  if (!SERIAL_RE.test(serial)) throw new HttpError(404, "Certificate not found.");
  // Only rows in `certificates` (author certificates) are reachable: staff CAs live in staff_cas and can never be targeted here.
  const c = await env.DB.prepare(
    `SELECT c.serial, c.developer_id, c.status, r.email, r.cn_handle FROM certificates c JOIN cert_requests r ON r.id = c.cert_request_id WHERE c.serial = ?1`,
  ).bind(serial.toUpperCase()).first<OwnCert>();
  if (!c) throw new HttpError(404, "Certificate not found.");
  if (c.developer_id !== githubId) throw new HttpError(403, "You can only revoke your own certificates.");
  return c;
}

/**
 * A developer revokes their OWN author certificate. Deliberately NOT subject to the block register (a blocked developer must still be
 * able to protect themselves), and it goes through exactly the same path as staff revocation: revocation row, status, audit row (actor =
 * the developer) and a republish of the issuing staff CA's CRL.
 */
export async function selfRevoke(env: Env, session: Actor, serial: string, reasonInput: unknown, noteInput: unknown): Promise<{ serial: string; reasonCode: SelfRevokeReason }> {
  const reasonCode = parseSelfRevokeReason(reasonInput);
  const note = typeof noteInput === "string" ? noteInput.trim().slice(0, 500) : "";
  const cert = await loadCertForOwner(env, serial, session.githubId);
  if (cert.status === "revoked") throw new HttpError(409, "That certificate is already revoked.");
  await revokeCerts(env, session, [cert.serial], note ? `${reasonCode}: ${note}` : reasonCode, "certificate.revoke.self");
  try {
    await createEmailSender(env).send({
      to: cert.email,
      subject: "Memoria signing: you revoked a certificate",
      text:
        `You revoked your Memoria developer certificate ${cert.serial} (${reasonCode}). This is permanent. Every DLL signed with it will be refused by loaders ` +
        `once their revocation lists refresh (up to 24 hours).\n\n` +
        (reasonCode === "keyCompromise"
          ? "Because you said the key was compromised, create a NEW key with `csr --new-key`, then submit a new request. The old key can never be certified again.\n"
          : "To sign again you need a new key and CSR, and staff approval.\n") +
        "If you did not do this, contact the Memoria staff immediately.",
    });
  } catch (e) {
    console.error("self-revoke confirmation email failed:", e instanceof Error ? e.message : "unknown error"); // best effort: never undo the revoke
  }
  return { serial: cert.serial, reasonCode };
}
