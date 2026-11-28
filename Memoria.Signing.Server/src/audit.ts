import type { Env } from "./env";
import { nowIso } from "./util";

export interface Actor {
  /** Numeric GitHub id: the identity. */
  githubId: string;
  /** Login at the time of the action: display only. */
  login: string;
}

export type AuditAction =
  | "request.approve" | "request.deny" | "certificate.revoke" | "certificate.revoke.self" | "blocklist.add" | "blocklist.remove"
  | "staff_ca.issue" | "staff_ca.retire" | "staff_ca.propose_revoke" | "staff_ca.confirm_revoke" | "staff_ca.cancel_revoke" | "staff_ca.expire_revoke"
  | "role.change" | "developer.block" | "developer.unblock" | "email.block" | "email.unblock";

export interface AuditRow {
  id: number;
  at: string;
  actor_id: string;
  actor_login: string;
  action: string;
  target_type: string;
  target_id: string;
  note: string | null;
}

/** Prepared INSERT for DB.batch([...]) so the audit row commits atomically with the change it describes. */
export function auditStatement(env: Env, actor: Actor, action: AuditAction, targetType: string, targetId: string, note: string | null): D1PreparedStatement {
  return env.DB.prepare(
    "INSERT INTO audit_log (at, actor_id, actor_login, action, target_type, target_id, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
  ).bind(nowIso(), actor.githubId, actor.login, action, targetType, targetId, note ? note.slice(0, 500) : null);
}

export const writeAudit = (env: Env, actor: Actor, action: AuditAction, targetType: string, targetId: string, note: string | null) =>
  auditStatement(env, actor, action, targetType, targetId, note).run();
