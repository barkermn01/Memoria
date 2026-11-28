export function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

export function text(body: string, status = 200, contentType = "text/plain; charset=utf-8"): Response {
  return new Response(body, { status, headers: { "content-type": contentType, "cache-control": "no-store" } });
}

export class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export const nowIso = () => new Date().toISOString();

export function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomHex(byteLength: number): string {
  return hex(crypto.getRandomValues(new Uint8Array(byteLength)));
}

export async function sha256Hex(s: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
}

/** base64url (no padding) of SHA-256(s): the PKCE S256 transform. */
export async function sha256Base64Url(s: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function timingSafeEqual(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

export const wantsHtml = (req: Request) => (req.headers.get("accept") ?? "").includes("text/html");
export const isFormPost = (req: Request) => (req.headers.get("content-type") ?? "").includes("application/x-www-form-urlencoded");

/** Post-redirect targets from forms: only same-site admin/developer paths (no scheme, no //host). */
const NEXT_RE = /^\/(admin|developer)(\/[A-Za-z0-9\/_?=&.%-]*)?$/;
export const safeNext = (v: unknown, fallback: string): string => (typeof v === "string" && NEXT_RE.test(v) && !v.includes("//") ? v : fallback);

// ---- flash messages: a short-lived cookie read (and cleared) by the next rendered page -------------------------------------------
export const FLASH_COOKIE = "memoria_flash";
export type FlashKind = "success" | "error" | "info";
export interface Flash { kind: FlashKind; message: string }
export function flashCookie(kind: FlashKind, message: string): string {
  return `${FLASH_COOKIE}=${kind}.${encodeURIComponent(message.slice(0, 300))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=60`;
}
export const clearFlashCookie = () => `${FLASH_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
export function readFlash(req: Request): Flash | null {
  const m = new RegExp(`(?:^|;\\s*)${FLASH_COOKIE}=(success|error|info)\\.([^;]*)`).exec(req.headers.get("cookie") ?? "");
  if (!m) return null;
  try {
    return { kind: m[1] as FlashKind, message: decodeURIComponent(m[2]).slice(0, 300) };
  } catch {
    return null;
  }
}
/** Reads a JSON or form-encoded body into a plain string map. */
export async function readBody(req: Request): Promise<Record<string, any>> {
  const ct = req.headers.get("content-type") ?? "";
  try {
    if (ct.includes("application/json")) return ((await req.json()) as Record<string, any>) ?? {};
    if (ct.includes("application/x-www-form-urlencoded")) return Object.fromEntries(await (await req.formData()).entries());
  } catch {
    throw new HttpError(400, "Malformed request body.");
  }
  return {};
}

export function pemToDerBase64(pem: string): string {
  return pem.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
}
