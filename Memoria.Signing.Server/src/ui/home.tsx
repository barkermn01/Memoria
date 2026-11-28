import type { Context } from "hono";
import type { FC } from "hono/jsx";
import type { AppEnv } from "../app";
import { Card } from "./components";
import { SignInButton } from "./errors";
import { view } from "./view";

export const renderHome = (c: Context<AppEnv>) =>
  view(c, { title: "Home", section: "home" }, <HomePage signedIn={!!c.get("user")} staff={!!c.get("user")?.staff} />);

export const HomePage: FC<{ signedIn: boolean; staff: boolean }> = ({ signedIn, staff }) => (
  <>
    <section class="hero">
      <h1>
        Sign your Memoria mods. <span class="gradient-text">Trust what you load.</span>
      </h1>
      <p class="lead">
        Memoria Mod Signing issues code-signing certificates to mod authors and publishes the revocation data the game loader uses to decide which mod DLLs to trust.
        Your private key never leaves your machine.
      </p>
      <div class="actions">
        {signedIn ? <a class="btn btn-lg" href="/developer">Open my dashboard</a> : <SignInButton mode="developer" />}
        <a class="btn btn-secondary btn-lg" href="/developer">For developers</a>
        {staff ? <a class="btn btn-secondary btn-lg" href="/admin">Staff area</a> : <a class="btn btn-ghost btn-lg" href="/admin">Staff sign-in</a>}
      </div>
    </section>

    <Card title="How it works">
      <ol class="steps">
        <li>
          <strong>Sign in with GitHub</strong>
          <span class="muted">Your numeric GitHub id identifies you. Logins can change, ids do not.</span>
        </li>
        <li>
          <strong>Create a key and CSR locally</strong>
          <span class="muted">The Memoria CLI makes the key on your machine and a certificate signing request that holds only the public key.</span>
        </li>
        <li>
          <strong>Submit the request</strong>
          <span class="muted">Upload the CSR with your handle, email and a source sample for malware vetting (staff only). Confirm your email with a 6-digit code.</span>
        </li>
        <li>
          <strong>Staff review, then sign</strong>
          <span class="muted">After approval, download your certificate (full chain, plus a .p7b the Windows viewer can open), install it with the CLI and sign your mod DLLs. Players' loaders verify Author, Staff CA, Issuing CA and the Memoria Root, and check revocations.</span>
        </li>
      </ol>
    </Card>
    <Card title="For mod authors">
      <p>Sign in with GitHub, request a certificate, verify your email and download your certificate once staff approve it.</p>
      <a class="btn btn-secondary" href="/developer">Developer area</a>
    </Card>
    <Card title="For staff">
      <p>Review requests and source samples, approve or deny, run your own Staff CA, revoke certificates, block developers and bad DLL hashes. Every action is logged.</p>
      <a class="btn btn-secondary" href="/admin">Admin area</a>
    </Card>
    <Card title="Public revocation data">
      <p>Loaders, players and Windows can fetch these without signing in:</p>
      <ul>
        <li><a href="/pki/root.crt">Root certificate</a> (<a href="/pki/root.pem">PEM</a>) and <a href="/pki/issuing1.crt">Issuing CA certificate</a></li>
        <li><a href="/crl/root.crl">Root CRL</a> and <a href="/crl/issuing.crl">Issuing CA CRL</a> (revoked Staff CAs)</li>
        <li><a href="/crl/index.json">CRL index</a>: one CRL per Staff CA (revoked developer certificates)</li>
        <li><a href="/crl/dll-blocklist.json">Signed DLL blocklist</a></li>
      </ul>
    </Card>
    <div class="alert alert-warn">
      <div><p><strong>Proof of concept.</strong> Certificates form a 4-tier chain (Root, Issuing CA, a Staff CA per approving staff member, then your certificate). Windows will show the whole path but mark the Memoria Root as not trusted: that is by design, Memoria's own verifier decides, the Root is never installed into Windows.</p></div>
    </div>
  </>
);
