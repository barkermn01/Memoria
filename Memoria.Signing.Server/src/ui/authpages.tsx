import { Alert } from "./components";
import { messagePage, SignInButton } from "./errors";
import type { UserInfo } from "./layout";

export const configErrorResponse = () =>
  messagePage(
    503,
    "GitHub login is not configured",
    <>
      <Alert kind="warn">
        <p>
          The server has no <code>GITHUB_CLIENT_ID</code> / <code>GITHUB_CLIENT_SECRET</code>.
        </p>
      </Alert>
      <p>
        Create a GitHub App (callback URL <code>PUBLIC_BASE_URL/auth/github/callback</code>), put its client id and a client secret in{" "}
        <code>Memoria.Signing.Server/.dev.vars</code>, and restart the server. See docs/mod-signing-manual-test.md.
      </p>
    </>,
  );

export const cliInvalidResponse = () =>
  messagePage(
    400,
    "Invalid CLI login request",
    <Alert kind="danger">
      <p>
        cli_port must be an integer 1024-65535, cli_challenge a base64url SHA-256, and mode must be developer.
      </p>
    </Alert>,
  );

export const signInFailedResponse = (status: number, message: string) =>
  messagePage(
    status,
    "Sign-in failed",
    <>
      <Alert kind="danger">
        <p>{message}</p>
      </Alert>
      <div class="actions">
        <SignInButton mode="developer" />
      </div>
      <p class="muted small">Using the CLI? Run <code>login</code> again instead.</p>
    </>,
  );

export const signedOutResponse = () =>
  messagePage(
    200,
    "Signed out",
    <>
      <p>You are signed out of Memoria Mod Signing.</p>
      <div class="actions">
        <SignInButton mode="developer" />
        <SignInButton mode="admin" label="Staff sign-in" />
      </div>
    </>,
  );

/** GET /developer/session-token: the manual `--session-token` override for the CLI, shown only to the signed-in owner. */
export const sessionTokenResponse = (user: UserInfo, token: string) =>
  messagePage(
    200,
    "CLI session token",
    <>
      <Alert kind="warn">
        <p>
          This token is a secret: it acts as you for 8 hours. Only use it with <code>--session-token</code> if the CLI browser login cannot be used.
          Never paste it anywhere else.
        </p>
      </Alert>
      <pre>{token}</pre>
    </>,
    user,
  );
