import type { Child, FC, PropsWithChildren } from "hono/jsx";
import { Alert } from "./components";
import { GitHubIcon, Layout, renderDocument, type UserInfo } from "./layout";

export const SignInButton: FC<{ mode?: "admin" | "developer"; label?: string }> = ({ mode = "developer", label = "Sign in with GitHub" }) => (
  <a class="btn btn-lg" href={`/auth/github/login?mode=${mode}`}>
    <GitHubIcon /> {label}
  </a>
);

const TITLES: Record<number, string> = {
  400: "Bad request", 401: "Sign-in required", 403: "Not allowed", 404: "Page not found", 409: "Conflict", 410: "Gone",
  413: "Too large", 429: "Slow down", 500: "Something went wrong", 502: "Upstream error", 503: "Service unavailable",
};

/** Generic message page used by the login flow and anything else that needs a plain titled page. */
export function messagePage(status: number, title: string, body: Child, user?: UserInfo | null, headers: Record<string, string> = {}): Response {
  return renderDocument(
    <Layout title={title} user={user ?? null} section="auth">
      <div class="error-page">
        <h1>{title}</h1>
        {body}
      </div>
    </Layout>,
    status,
    headers,
  );
}

export const ErrorBody: FC<PropsWithChildren<{ status: number; message?: string }>> = ({ status, message, children }) => (
  <div class="error-page">
    <p class="code"><span>{status}</span></p>
    <h1>{TITLES[status] ?? "Error"}</h1>
    {message ? <p class="muted">{message}</p> : null}
    {children}
    <div class="actions">
      <a class="btn" href="/">Back to the home page</a>
    </div>
  </div>
);

/** HTML error page for browsers (Accept: text/html). API clients get JSON instead (see index.ts). */
export function errorResponse(status: number, message: string, user?: UserInfo | null): Response {
  return renderDocument(
    <Layout title={TITLES[status] ?? `Error ${status}`} user={user ?? null} section="auth">
      <ErrorBody status={status} message={message} />
    </Layout>,
    status,
  );
}

/** 403 for a signed-in browser whose database role is not staff/admin. Shows login AND numeric id so an admin can grant the role. */
export function notStaffResponse(login: string, githubId: string, signedIn: boolean): Response {
  const user: UserInfo | null = signedIn ? { githubId, login, role: "user", staff: false, admin: false } : null;
  return renderDocument(
    <Layout title="Not authorised (staff only)" user={user} section="auth">
      <div class="error-page">
        <p class="code"><span>403</span></p>
        <h1>Staff only</h1>
        <Alert kind="danger">
          <p>
            GitHub user <strong>{login}</strong> (numeric id <strong class="mono">{githubId}</strong>) does not have the staff role, so you cannot use the admin pages.
          </p>
        </Alert>
        <p>
          Roles are managed by the Memoria admins on the Users page and are tied to the numeric GitHub id, not the login (logins can be renamed or
          re-registered). Send an admin the numeric id above and ask them to grant the staff role. You can still use the developer pages.
        </p>
        <div class="actions">
          {signedIn ? (
            <form method="post" action="/auth/logout">
              <button class="btn btn-secondary" type="submit">Sign out</button>
            </form>
          ) : null}
          <SignInButton mode="admin" label="Sign in as a different GitHub user" />
        </div>
        <p class="muted small">To switch accounts, sign out here and make sure github.com is signed in as the other user first.</p>
      </div>
    </Layout>,
    403,
  );
}
