import type { Actor } from "./audit";
import type { Env } from "./env";
import { HttpError, nowIso } from "./util";

/**
 * Roles are stored in D1 (developers.role), keyed by the NUMERIC GitHub id; the login is a display-only snapshot.
 *   user  - signed in with GitHub: can request certificates.
 *   staff - can review/approve, retire their own Staff CA, propose/confirm Staff CA abuse revocation, block developers.
 *   admin - everything staff can do, plus manage roles (/admin/users).
 * The role is read from the database on EVERY request (never cached in the session), so a demotion takes effect immediately.
 *
 * BOOTSTRAP_ADMIN_GITHUB_IDS (config) only seeds admins that do not yet exist in the table on their first sign-in. It never
 * overrides an existing row, so after that the database is authoritative.
 */
export type Role = "user" | "staff" | "admin";
export const ROLES: readonly Role[] = ["user", "staff", "admin"];
export const isRole = (v: unknown): v is Role => typeof v === "string" && (ROLES as readonly string[]).includes(v);

export function parseBootstrapAdminIds(env: Pick<Env, "BOOTSTRAP_ADMIN_GITHUB_IDS">): number[] {
  const v = env.BOOTSTRAP_ADMIN_GITHUB_IDS;
  if (!Array.isArray(v) || !v.every((x) => typeof x === "number" && Number.isSafeInteger(x) && x > 0)) {
    throw new HttpError(
      500,
      "BOOTSTRAP_ADMIN_GITHUB_IDS must be a JSON array of positive integers (numeric GitHub user ids), e.g. [37368], in the Worker vars.",
    );
  }
  return v as number[];
}

export const isStaffRole = (r: Role | null | undefined): boolean => r === "staff" || r === "admin";
export const isAdminRole = (r: Role | null | undefined): boolean => r === "admin";

/** Current role from the database; null when the id has never signed in. */
export async function getRole(env: Env, githubId: string | number): Promise<Role | null> {
  const id = String(githubId);
  if (!/^[0-9]{1,12}$/.test(id)) return null;
  const row = await env.DB.prepare("SELECT role FROM developers WHERE id = ?1").bind(id).first<{ role: string }>();
  return row && isRole(row.role) ? row.role : null;
}

/**
 * Upserts the developers row on sign-in (login snapshot refreshed). A NEW row whose id is in BOOTSTRAP_ADMIN_GITHUB_IDS is created as
 * admin (audited); an existing row's role is never touched here. Returns the effective role.
 */
export async function ensureUserRow(env: Env, githubId: string, login: string): Promise<Role> {
  const existing = await getRole(env, githubId);
  if (existing) {
    await env.DB.prepare("UPDATE developers SET github_login = ?2 WHERE id = ?1").bind(githubId, login).run();
    return existing;
  }
  const bootstrap = parseBootstrapAdminIds(env).includes(Number(githubId));
  const role: Role = bootstrap ? "admin" : "user";
  const now = nowIso();
  await env.DB.prepare("INSERT INTO developers (id, github_login, created_at, role, role_updated_at) VALUES (?1, ?2, ?3, ?4, ?3) ON CONFLICT(id) DO UPDATE SET github_login = excluded.github_login")
    .bind(githubId, login, now, role).run();
  if (bootstrap) {
    await env.DB.prepare("INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note) VALUES (?1, ?2, ?3, 'role.change', 'user', ?2, ?4)")
      .bind(now, githubId, login, "none->admin (bootstrap)").run();
  }
  return (await getRole(env, githubId)) ?? role;
}

export interface RoleChange {
  targetId: string;
  targetLogin: string;
  oldRole: Role;
  newRole: Role;
  /** The target still has an active Staff CA that was marked for retirement (it is NOT revoked). */
  markedForRetirement: boolean;
}

/**
 * Admin-only role change. Rules:
 *  - the actor must currently be an admin (re-checked against the database);
 *  - the last remaining admin can never be demoted (which also prevents self-lockout);
 *  - demoting someone out of staff duty does NOT revoke their Staff CA: it is marked needs_retirement for a human to retire;
 *  - the change and its audit row are written in one batch; the audit row records who, target id, old role and new role.
 */
export async function setRole(env: Env, actor: Actor, targetId: string, newRole: unknown): Promise<RoleChange> {
  if (!isRole(newRole)) throw new HttpError(400, "role must be user, staff or admin.");
  if (!/^[0-9]{1,12}$/.test(targetId)) throw new HttpError(404, "Unknown user.");
  if ((await getRole(env, actor.githubId)) !== "admin") throw new HttpError(403, "Only admins can change roles.");
  const target = await env.DB.prepare("SELECT id, github_login, role FROM developers WHERE id = ?1").bind(targetId).first<{ id: string; github_login: string; role: string }>();
  if (!target || !isRole(target.role)) throw new HttpError(404, "Unknown user.");
  const oldRole = target.role;
  if (oldRole === newRole) throw new HttpError(409, `${target.github_login} already has the ${newRole} role.`);

  const now = nowIso();
  // The guard is part of the UPDATE itself so two concurrent demotions cannot both succeed: an admin may only leave the admin role while
  // another admin exists.
  const [update] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE developers SET role = ?2, role_updated_at = ?3
        WHERE id = ?1 AND role = ?4 AND (?4 <> 'admin' OR ?2 = 'admin' OR (SELECT COUNT(*) FROM developers WHERE role = 'admin') > 1)`,
    ).bind(targetId, newRole, now, oldRole),
    env.DB.prepare(
      `INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note)
       SELECT ?1, ?2, ?3, 'role.change', 'user', ?4, ?5 WHERE changes() = 1`,
    ).bind(now, actor.githubId, actor.login, targetId, `${oldRole}->${newRole}`),
  ]);
  if (!update.meta.changes) {
    if (oldRole === "admin") throw new HttpError(409, "The last remaining admin cannot be demoted. Promote another admin first.");
    throw new HttpError(409, "The role changed in the meantime. Reload and try again.");
  }

  let markedForRetirement = false;
  if (!isStaffRole(newRole)) {
    const res = await env.DB.prepare("UPDATE staff_cas SET needs_retirement = 1 WHERE github_id = ?1 AND status = 'active'").bind(targetId).run();
    markedForRetirement = res.meta.changes > 0;
  } else {
    await env.DB.prepare("UPDATE staff_cas SET needs_retirement = 0 WHERE github_id = ?1 AND status = 'active'").bind(targetId).run();
  }
  return { targetId, targetLogin: target.github_login, oldRole, newRole, markedForRetirement };
}
