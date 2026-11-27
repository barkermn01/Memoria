import type { Env } from "./env";
import { HttpError } from "./util";

/**
 * Verifies a Cloudflare Turnstile token against the real siteverify endpoint.
 * Locally TURNSTILE_SECRET is Cloudflare's documented TEST secret (1x0000000000000000000000000000000AA = always
 * passes, 2x0000000000000000000000000000000AA = always fails), so only the TEST path is exercised, not a live widget.
 */
export async function verifyTurnstile(env: Env, token: unknown, ip: string | null): Promise<void> {
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) throw new HttpError(400, "Turnstile token is required.");
  if (!env.TURNSTILE_SECRET) throw new HttpError(500, "Turnstile is not configured.");
  const form = new FormData();
  form.set("secret", env.TURNSTILE_SECRET);
  form.set("response", token);
  if (ip) form.set("remoteip", ip);
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const data = (await res.json().catch(() => ({}))) as { success?: boolean };
  if (!res.ok || !data.success) throw new HttpError(403, "Turnstile verification failed.");
}
