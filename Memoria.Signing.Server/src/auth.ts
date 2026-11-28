import type { Env } from "./env";
import { ensureUserRow, getRole, isAdminRole, isStaffRole, type Role } from "./staff";
import { cliInvalidResponse, configErrorResponse, signedOutResponse, signInFailedResponse } from "./ui/authpages";
import { notStaffResponse } from "./ui/errors";
import type { UserInfo } from "./ui/layout";
import { e2eStubEnabled, devStubEnabled, E2E_STUB_USERS } from "./devstub";
import { HttpError, json, nowIso, randomHex, readBody, sha256Base64Url, timingSafeEqual } from "./util";
export interface Session {
  githubId: string;
  login: string;
  created: string;
}
const SESSION_TTL = 8 * 3600;
const COOKIE = "memoria_session";
const CLI_CODE_TTL = 300; // one-time CLI login code: 5 minutes at most
/** Role from the database on every call (never cached in the session): a demotion applies immediately. Logins are display-only. */
export const roleOf = async (env: Env, githubId: string | number): Promise<Role> => (await getRole(env, githubId)) ?? "user";
export const isStaff = async (env: Env, githubId: string | number) => isStaffRole(await getRole(env, githubId));
export const isAdmin = async (env: Env, githubId: string | number) => isAdminRole(await getRole(env, githubId));
export { notStaffResponse };
export const userInfo = async (env: Env, s: Session): Promise<UserInfo> => {
  const role = await roleOf(env, s.githubId);
  return { githubId: s.githubId, login: s.login, role, staff: isStaffRole(role), admin: isAdminRole(role) };
};
function tokenFrom(req: Request): string | null {
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer ")) return auth.slice(7).trim();
  const cookie = req.headers.get("cookie") ?? "";
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([0-9a-f]{64})`).exec(cookie);
  return m ? m[1] : null;
}
export async function getSession(req: Request, env: Env): Promise<Session | null> {
  const token = tokenFrom(req);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const raw = await env.KV.get(`session:${token}`);
  return raw ? (JSON.parse(raw) as Session) : null;
}
export async function requireSession(req: Request, env: Env): Promise<Session> {
  const s = await getSession(req, env);
  if (!s) throw new HttpError(401, "Login required (GitHub).");
  return s;
}
export function sameOriginOrThrow(req: Request): void {
  // State-changing requests authenticated by cookie must come from our own origin (CSRF defence in depth).
  if (req.method !== "GET" && !req.headers.get("authorization")) {
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) throw new HttpError(403, "Cross-origin request refused.");
  }
}
export async function requireStaff(req: Request, env: Env): Promise<Session> {
  const s = await requireSession(req, env);
  if (!(await isStaff(env, s.githubId))) throw new HttpError(403, "Staff role required.");
  sameOriginOrThrow(req);
  return s;
}
export async function requireAdmin(req: Request, env: Env): Promise<Session> {
  const s = await requireSession(req, env);
  if (!(await isAdmin(env, s.githubId))) throw new HttpError(403, "Admin role required.");
  sameOriginOrThrow(req);
  return s;
}
async function startSession(env: Env, githubId: string, login: string): Promise<string> {
  const token = randomHex(32);
  const session: Session = { githubId, login, created: nowIso() };
  await env.KV.put(`session:${token}`, JSON.stringify(session), { expirationTtl: SESSION_TTL });
  await ensureUserRow(env, githubId, login); // upserts the developers row (role = user, or admin for a NEW bootstrap id)
  return token;
}
// SameSite=Lax (not Strict): the session cookie is set by the response to GitHub's cross-site redirect and must be sent on
// the following redirect to /admin or /developer. Lax cookies are still not sent on cross-site POSTs (CSRF); requireStaff also checks Origin.
const cookieHeader = (token: string, env: Env, maxAge = SESSION_TTL) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${env.PUBLIC_BASE_URL.startsWith("https:") ? "; Secure" : ""}`;
// ---- Real GitHub login flow (GitHub App user authorization; also works for an OAuth App) --------------------
const githubConfigured = (env: Env) => !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET);
const redirectUri = (env: Env) => `${env.PUBLIC_BASE_URL.replace(/\/+$/, "")}/auth/github/callback`;
const CLI_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/; // base64url(SHA-256), no padding
/** Strict parse of the CLI loopback port: an integer string in 1024..65535, nothing else. */
export function parseCliPort(v: string): number | null {
  if (!/^[0-9]{4,5}$/.test(v)) return null;
  const n = Number(v);
  return n >= 1024 && n <= 65535 ? n : null;
}
interface OAuthState { mode: "admin" | "developer"; cliPort?: number; cliChallenge?: string }
/** GET /auth/github/login?mode=admin|developer[&cli_port=<1024-65535>&cli_challenge=<base64url S256>] */
export async function githubLogin(req: Request, env: Env): Promise<Response> {
  if (!githubConfigured(env)) return configErrorResponse();
  const q = new URL(req.url).searchParams;
  const state: OAuthState = { mode: q.get("mode") === "admin" ? "admin" : "developer" };
  if (q.has("cli_port") || q.has("cli_challenge")) {
    const port = parseCliPort(q.get("cli_port") ?? "");
    const challenge = q.get("cli_challenge") ?? "";
    if (port === null || !CLI_CHALLENGE_RE.test(challenge) || state.mode !== "developer")
      return cliInvalidResponse();
    state.cliPort = port;
    state.cliChallenge = challenge;
  }
  const nonce = randomHex(16);
  await env.KV.put(`oauthstate:${nonce}`, JSON.stringify(state), { expirationTtl: 600 });
  const u = new URL("https://github.com/login/oauth/authorize");
  u.searchParams.set("client_id", env.GITHUB_CLIENT_ID!);
  u.searchParams.set("redirect_uri", redirectUri(env));
  // No `scope`: GitHub Apps ignore it, and an OAuth App without scopes still returns the public profile (id, login) we need.
  u.searchParams.set("state", nonce);
  return new Response(null, { status: 302, headers: { location: u.toString(), "cache-control": "no-store" } });
}
/** GET /auth/github/callback */
export async function githubCallback(req: Request, env: Env): Promise<Response> {
  if (!githubConfigured(env)) return configErrorResponse();
  try {
    return await githubCallbackInner(req, env);
  } catch (e) {
    if (e instanceof HttpError) return signInFailedResponse(e.status, e.message);
    throw e;
  }
}
async function githubCallbackInner(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const state = url.searchParams.get("state");
  if (!state || !/^[0-9a-f]{32}$/.test(state)) throw new HttpError(400, "Missing or malformed state.");
  const stored = await env.KV.get(`oauthstate:${state}`);
  if (!stored) throw new HttpError(400, "Unknown or expired sign-in state (it is single use and lasts 10 minutes).");
  await env.KV.delete(`oauthstate:${state}`); // single use
  const st = JSON.parse(stored) as OAuthState;
  const code = url.searchParams.get("code");
  if (url.searchParams.get("error") || !code) throw new HttpError(401, "GitHub sign-in was cancelled or refused.");
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code, redirect_uri: redirectUri(env) }),
  });
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tokenJson.access_token) throw new HttpError(401, "GitHub rejected the authorization code.");
  const userRes = await fetch("https://api.github.com/user", {
    headers: { authorization: `Bearer ${tokenJson.access_token}`, "user-agent": "memoria-signing-poc", accept: "application/vnd.github+json" },
  });
  const user = (await userRes.json().catch(() => ({}))) as { id?: number; login?: string };
  if (!user.id || !user.login) throw new HttpError(401, "Could not read the GitHub profile.");
  const githubId = String(user.id);
  const login = user.login;
  if (st.mode === "admin") {
    // Do not create a session for non-staff: show which login AND numeric id were rejected so an admin can grant the role on /admin/users.
    await ensureUserRow(env, githubId, login);
    if (!(await isStaff(env, githubId))) return notStaffResponse(login, githubId, false);
    const token = await startSession(env, githubId, login);
    return new Response(null, { status: 302, headers: { location: "/admin", "set-cookie": cookieHeader(token, env), "cache-control": "no-store" } });
  }
  if (st.cliPort !== undefined && st.cliChallenge) {
    // CLI login: hand back only a one-time code, and ONLY to the validated loopback port. No other redirect target exists.
    const port = parseCliPort(String(st.cliPort));
    if (port === null) throw new HttpError(400, "Invalid CLI port.");
    const cliCode = randomHex(16);
    await env.KV.put(`clicode:${cliCode}`, JSON.stringify({ githubId, login, challenge: st.cliChallenge }), { expirationTtl: CLI_CODE_TTL });
    return new Response(null, { status: 302, headers: { location: `http://127.0.0.1:${port}/callback?code=${cliCode}`, "cache-control": "no-store" } });
  }
  // Web sign-in for developers: session cookie, then the developer dashboard.
  const token = await startSession(env, githubId, login);
  return new Response(null, { status: 302, headers: { location: "/developer", "set-cookie": cookieHeader(token, env), "cache-control": "no-store" } });
}
/** POST /auth/cli/token {code, verifier}: redeems the one-time CLI code (PKCE S256, single use) for a session token. */
export async function cliToken(req: Request, env: Env): Promise<Response> {
  const b = await readBody(req);
  const code = typeof b.code === "string" ? b.code : "";
  const verifier = typeof b.verifier === "string" ? b.verifier : "";
  if (!/^[0-9a-f]{32}$/.test(code) || !/^[A-Za-z0-9_-]{43,128}$/.test(verifier)) throw new HttpError(400, "code and verifier required.");
  const raw = await env.KV.get(`clicode:${code}`);
  if (!raw) throw new HttpError(400, "Unknown, used or expired login code.");
  await env.KV.delete(`clicode:${code}`); // single use, consumed even if the verifier is wrong
  const rec = JSON.parse(raw) as { githubId: string; login: string; challenge: string };
  if (!timingSafeEqual(await sha256Base64Url(verifier), rec.challenge)) throw new HttpError(400, "Verifier does not match the login challenge.");
  const token = await startSession(env, rec.githubId, rec.login);
  return json({ token, login: rec.login, staff: await isStaff(env, rec.githubId), expiresInSeconds: SESSION_TTL });
}
/** POST /auth/logout: deletes the server-side session. Browsers (form post) land on /auth/signed-out; API clients get JSON. */
export async function logout(req: Request, env: Env): Promise<Response> {
  sameOriginOrThrow(req);
  const token = tokenFrom(req);
  if (token && /^[0-9a-f]{64}$/.test(token)) await env.KV.delete(`session:${token}`);
  const clear = { "set-cookie": cookieHeader("", env, 0) };
  if ((req.headers.get("content-type") ?? "").includes("application/x-www-form-urlencoded"))
    return new Response(null, { status: 303, headers: { location: "/auth/signed-out", ...clear } });
  return json({ signedOut: true }, 200, clear);
}
/** GET /auth/signed-out */
export const signedOutPage = () => signedOutResponse();
/** Browser visiting a protected page without a session goes to the real GitHub login. */
export async function redirectToLogin(req: Request, env: Env, mode: "admin" | "developer"): Promise<Response | null> {
  if (await getSession(req, env)) return null;
  return new Response(null, { status: 302, headers: { location: `/auth/github/login?mode=${mode}` } });
}
export const adminRedirectToLogin = (req: Request, env: Env) => redirectToLogin(req, env, "admin");
/** The raw session token of the current request (cookie or bearer), for the manual CLI override page. */
export const currentToken = (req: Request): string | null => tokenFrom(req);
// ---- STUB: E2E-only login bypass -----------------------------------------------------------------------
/**
 * POST /auth/dev-login {login, id}. *** STUB, AUTOMATED E2E ONLY - NOT REAL GITHUB AUTH. ***
 * Gated by DEV_STUB=1 + ENVIRONMENT=development AND E2E_STUB_EMAIL=1 (passed only by `wsl-dev.sh dev-e2e`); else 404.
 */
export async function devLogin(req: Request, env: Env): Promise<Response> {
  if (!devStubEnabled(env)) throw new HttpError(404, "Not found.");
  if (!e2eStubEnabled(env)) throw new HttpError(404, "Not found.");
  const body = await readBody(req);
  const login = String(body.login ?? "");
  const id = String(body.id ?? "");
  if (!/^[A-Za-z0-9-]{1,39}$/.test(login) || !/^[0-9]{1,12}$/.test(id)) throw new HttpError(400, "login and numeric id required.");
  // The fixed E2E stub users are seeded into the database WITH their role (the only way local dev gets a 2nd staffer / an admin).
  const stub = E2E_STUB_USERS[id];
  if (stub) {
    await env.DB.prepare("INSERT INTO developers (id, github_login, created_at, role, role_updated_at) VALUES (?1, ?2, ?3, ?4, ?3) ON CONFLICT(id) DO UPDATE SET github_login = excluded.github_login, role = excluded.role, role_updated_at = excluded.role_updated_at")
      .bind(id, login, nowIso(), stub.role).run();
  }
  const token = await startSession(env, id, login);
  const role = await roleOf(env, id);
  return json({ token, login, staff: isStaffRole(role), admin: isAdminRole(role), role }, 200, { "set-cookie": cookieHeader(token, env) });
}
