import type { Env } from "./env";
import type { Session } from "./auth";
import type { UserInfo } from "./ui/layout";
import type { Flash } from "./util";

/** Hono app typing: bindings plus the per-request values set by the session middleware in index.ts. */
export type AppEnv = {
  Bindings: Env;
  Variables: {
    session: Session | null;
    user: UserInfo | null;
    flash: Flash | null;
  };
};
