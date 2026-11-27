import type { Env } from "./env";
import { devStubEnabled } from "./devstub";
import { HttpError, nowIso } from "./util";

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
}

export interface EmailSender {
  send(mail: OutgoingEmail): Promise<void>;
}

/** Real implementation: Resend HTTP API. NOT exercised by local tests (no key, no network send). */
export class ResendEmailSender implements EmailSender {
  constructor(private apiKey: string, private from: string) {}

  async send(mail: OutgoingEmail): Promise<void> {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}`, "content-type": "application/json" },
      body: JSON.stringify({ from: this.from, to: [mail.to], subject: mail.subject, text: mail.text }),
    });
    if (!res.ok) throw new HttpError(502, `Resend rejected the email (${res.status}).`);
  }
}

/**
 * STUB (local development only, gated by DEV_STUB=1): records mail in KV instead of sending it, so the
 * end-to-end test can read the verification code via GET /dev/last-email?to=... . Not a real delivery path.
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
  if (devStubEnabled(env)) return new StubEmailSender(env.KV);
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) throw new HttpError(500, "Email is not configured (RESEND_API_KEY / EMAIL_FROM).");
  return new ResendEmailSender(env.RESEND_API_KEY, env.EMAIL_FROM);
}
