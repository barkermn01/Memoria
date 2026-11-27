import type { Env } from "./env";
import { devStubEnabled } from "./devstub";
import { HttpError, escapeHtml, json, nowIso, randomHex, readBody } from "./util";

export interface Session {
  githubId: string;
  login: string;
  created: string;
}

const SESSION_TTL = 8 * 3600;
const COOKIE = "memoria_session";

export const isStaff = (env: Env, login: string) =>
  env.STAFF_GITHUB_LOGINS.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean).includes(login.toLowerCase());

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

export async function requireStaff(req: Request, env: Env): Promise<Session> {
  const s = await requireSession(req, env);
  if (!isStaff(env, s.login)) throw new HttpError(403, "Not on the staff allowlist.");
  // State-changing admin requests authenticated by cookie must come from our own origin (CSRF defence in depth;
  // the cookie is also SameSite=Strict).
  if (req.method !== "GET" && !req.headers.get("authorization")) {
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) throw new HttpError(403, "Cross-origin request refused.");
  }
  return s;
}

async function startSession(env: Env, githubId: string, login: string): Promise<string> {
  const token = randomHex(32);
  const session: Session = { githubId, login, created: nowIso() };
  await env.KV.put(`session:${token}`, JSON.stringify(session), { expirationTtl: SESSION_TTL });
  await env.DB.prepare("INSERT INTO developers (id, github_login, created_at) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET github_login = excluded.github_login")
    .bind(githubId, login, nowIso())
    .run();
  return token;
}

const cookieHeader = (token: string, env: Env) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL}${env.ENVIRONMENT === "production" ? "; Secure" : ""}`;

// ---- Real GitHub OAuth flow ----------------------------------------------------------------------
/** GET /auth/github/login?mode=admin|developer */
export async function githubLogin(req: Request, env: Env): Promise<Response> {
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) throw new HttpError(503, "GitHub OAuth is not configured (GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET).");
  const mode = new URL(req.url).searchParams.get("mode") === "admin" ? "admin" : "developer";
  const state = randomHex(16);
  await env.KV.put(`oauthstate:${state}`, JSON.stringify({ mode }), { expirationTtl: 600 });
  const u = new URL("https://github.com/login/oauth/authorize");
  u.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  u.searchParams.set("redirect_uri", `${env.PUBLIC_BASE_URL}/auth/github/callback`);
  u.searchParams.set("scope", "read:user");
  u.searchParams.set("state", state);
  return Response.redirect(u.toString(), 302);
}

/** GET /auth/github/callback */
export async function githubCallback(req: Request, env: Env): Promise<Response> {
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) throw new HttpError(503, "GitHub OAuth is not configured.");
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state || !/^[0-9a-f]{32}$/.test(state)) throw new HttpError(400, "Missing code or state.");
  const stored = await env.KV.get(`oauthstate:${state}`);
  if (!stored) throw new HttpError(400, "Unknown or expired OAuth state.");
  await env.KV.delete(`oauthstate:${state}`); // single use
  const { mode } = JSON.parse(stored) as { mode: "admin" | "developer" };

  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: `${env.PUBLIC_BASE_URL}/auth/github/callback`,
    }),
  });
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tokenJson.access_token) throw new HttpError(401, "GitHub rejected the authorization code.");
  const userRes = await fetch("https://api.github.com/user", {
    headers: { authorization: `Bearer ${tokenJson.access_token}`, "user-agent": "memoria-signing-poc", accept: "application/vnd.github+json" },
  });
  const user = (await userRes.json().catch(() => ({}))) as { id?: number; login?: string };
  if (!user.id || !user.login) throw new HttpError(401, "Could not read the GitHub profile.");

  const token = await startSession(env, String(user.id), user.login);
  return sessionResponse(req, env, token, user.login, mode === "admin");
}

// ---- STUB: GitHub OAuth dev bypass (local only) ----------------------------------------------------
/** POST /auth/dev-login {login, id}. STUB gated by DEV_STUB=1 + ENVIRONMENT=development. Not real GitHub auth. */
export async function devLogin(req: Request, env: Env): Promise<Response> {
  if (!devStubEnabled(env)) throw new HttpError(404, "Not found.");
  const body = await readBody(req);
  const login = String(body.login ?? "");
  const id = String(body.id ?? "");
  if (!/^[A-Za-z0-9-]{1,39}$/.test(login) || !/^[0-9]{1,12}$/.test(id)) throw new HttpError(400, "login and numeric id required.");
  const token = await startSession(env, id, login);
  return sessionResponse(req, env, token, login, false, true);
}

function sessionResponse(req: Request, env: Env, token: string, login: string, adminRedirect: boolean, forceJson = false): Response {
  const headers = { "set-cookie": cookieHeader(token, env) };
  if (adminRedirect) return new Response(null, { status: 302, headers: { ...headers, location: "/admin/pending" } });
  if (forceJson || !(req.headers.get("accept") ?? "").includes("text/html"))
    return json({ token, login, staff: isStaff(env, login) }, 200, headers);
  return new Response(
    `<!doctype html><meta charset=utf-8><title>Signed in</title><h1>Signed in as ${escapeHtml(login)}</h1>` +
      `<p>Paste this session token into the Memoria compiler when asked (it expires in 8 hours):</p><pre>${escapeHtml(token)}</pre>`,
    { headers: { "content-type": "text/html; charset=utf-8", ...headers } },
  );
}
