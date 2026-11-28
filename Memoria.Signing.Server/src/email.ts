import type { Env } from "./env";
import { e2eStubEnabled } from "./devstub";
import { HttpError, nowIso } from "./util";
export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
}
export interface EmailSender {
  send(mail: OutgoingEmail): Promise<void>;
}
/** "Name <addr@domain>" or "addr@domain" -> value accepted by the send_email binding's `from`. */
export function parseFrom(from: string): string | { email: string; name: string } {
  const m = /^\s*(.*?)\s*<([^<>]+)>\s*$/.exec(from);
  return m && m[1] ? { email: m[2], name: m[1].replace(/^"|"$/g, "") } : m ? m[2] : from.trim();
}
/** Maps Cloudflare Email Service error codes to clear errors (the code itself is never user-secret). */
export function mapEmailError(e: unknown): HttpError {
  const code = typeof (e as any)?.code === "string" ? ((e as any).code as string) : "";
  switch (code) {
    case "E_SENDER_DOMAIN_NOT_AVAILABLE":
      return new HttpError(503, "Email is not available: the sender domain (EMAIL_FROM) is not onboarded to Cloudflare Email Service. [E_SENDER_DOMAIN_NOT_AVAILABLE]");
    case "E_RECIPIENT_PLAN_RESTRICTED":
      return new HttpError(502, "Email refused: this Cloudflare plan can only send to verified destination addresses (arbitrary recipients need Workers Paid). [E_RECIPIENT_PLAN_RESTRICTED]");
    case "E_RATE_LIMIT_EXCEEDED":
      return new HttpError(429, "Email rate limit exceeded; try again later. [E_RATE_LIMIT_EXCEEDED]");
    default:
      return new HttpError(502, code ? `Email could not be sent. [${code}]` : "Email could not be sent.");
  }
}
/** Cloudflare Email Service (`send_email` Workers binding). Under local `wrangler dev` the binding is simulated (logged + saved to files, not delivered). */
export class CloudflareEmailSender implements EmailSender {
  constructor(private binding: SendEmail, private from: string) {}
  async send(mail: OutgoingEmail): Promise<void> {
    try {
      await this.binding.send({ to: mail.to, from: parseFrom(this.from), subject: mail.subject, text: mail.text });
    } catch (e) {
      console.error("send_email failed", (e as any)?.code ?? "(no code)", (e as any)?.message ?? "");
      throw mapEmailError(e);
    }
  }
}
/**
 * STUB (automated E2E only, gated by DEV_STUB=1 + E2E_STUB_EMAIL=1): records mail in KV instead of sending it, so the
 * end-to-end test can read the verification code via GET /dev/last-email?to=... . Not a delivery path.
 */
export class StubEmailSender implements EmailSender {
  constructor(private kv: KVNamespace) {}
  async send(mail: OutgoingEmail): Promise<void> {
    const key = stubMailKey(mail.to);
    const existing = JSON.parse((await this.kv.get(key)) ?? "[]") as unknown[];
    existing.push({ ...mail, at: nowIso() });
    await this.kv.put(key, JSON.stringify(existing.slice(-20)), { expirationTtl: 3600 });
  }
}
export const stubMailKey = (to: string) => `stubmail:${to.toLowerCase()}`;
export function createEmailSender(env: Env): EmailSender {
  if (e2eStubEnabled(env)) return new StubEmailSender(env.KV);
  if (!env.EMAIL) throw new HttpError(500, "Email is not configured (missing send_email binding EMAIL).");
  if (!env.EMAIL_FROM) throw new HttpError(500, "Email is not configured (EMAIL_FROM).");
  return new CloudflareEmailSender(env.EMAIL, env.EMAIL_FROM);
}
