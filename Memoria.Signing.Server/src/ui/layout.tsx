import type { Child, FC, PropsWithChildren } from "hono/jsx";
import type { Flash } from "../util";
import { FlashMessage } from "./components";

export interface UserInfo {
  /** Numeric GitHub user id (the identity). */
  githubId: string;
  /** GitHub login (display only). */
  login: string;
  /** Role from the database (user | staff | admin). */
  role: "user" | "staff" | "admin";
  /** role is staff or admin */
  staff: boolean;
  /** role is admin */
  admin: boolean;
}

export type Section = "home" | "developer" | "admin" | "auth";

export interface LayoutProps {
  title: string;
  user?: UserInfo | null;
  flash?: Flash | null;
  section?: Section;
  /** href of the active sub-navigation entry */
  active?: string;
  /** Load Cloudflare Turnstile's script (request form only). */
  turnstile?: boolean;
}

const Logo: FC = () => (
  <svg viewBox="0 0 32 32" role="img" aria-label="Memoria logo">
    <defs>
      <linearGradient id="memoria-logo-grad" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#8b8dff" />
        <stop offset="1" stop-color="#d28bff" />
      </linearGradient>
    </defs>
    <path d="M16 2 4 7v8c0 7.5 5 13 12 15 7-2 12-7.5 12-15V7z" fill="url(#memoria-logo-grad)" />
    <path d="M10.5 21V11l5.5 6 5.5-6v10" fill="none" stroke="#10132b" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" />
  </svg>
);

export const GitHubIcon: FC = () => (
  <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
    <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
  </svg>
);

const NavLink: FC<PropsWithChildren<{ href: string; current: boolean }>> = ({ href, current, children }) => (
  <a href={href} aria-current={current ? "page" : undefined}>{children}</a>
);

const ADMIN_NAV: Array<[string, string, boolean?]> = [
  ["/admin", "Dashboard"],
  ["/admin/pending", "Pending"],
  ["/admin/requests", "All requests"],
  ["/admin/certificates", "Certificates"],
  ["/admin/staff-cas", "Staff CAs"],
  ["/admin/blocked", "Blocked developers"],
  ["/admin/blocklist", "DLL blocklist"],
  ["/admin/users", "Users", true], // third element: admin only
  ["/admin/audit", "Audit log"],
];
const DEV_NAV: Array<[string, string]> = [
  ["/developer", "My dashboard"],
  ["/developer/request", "Request a certificate"],
];

/** The avatar URL is built from the numeric id (never from user-supplied text), so it can only point at GitHub's avatar host. */
export const avatarUrl = (githubId: string) => `https://avatars.githubusercontent.com/u/${encodeURIComponent(githubId)}?s=64`;

export const Layout: FC<PropsWithChildren<LayoutProps>> = ({ title, user, flash, section = "home", active, turnstile, children }) => (
  <html lang="en">
    <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <meta name="color-scheme" content="dark light" />
      <title>{title} - Memoria Mod Signing</title>
      <link rel="stylesheet" href="/assets/app.css" />
      {turnstile ? <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script> : null}
    </head>
    <body>
      <a class="skip-link" href="#main">Skip to content</a>
      <header class="site-header">
        <div class="bar">
          <a class="brand" href="/">
            <Logo />
            <span>
              Memoria
              <small>Mod Signing</small>
            </span>
          </a>
          <nav class="nav" aria-label="Main">
            <NavLink href="/" current={section === "home"}>Home</NavLink>
            <NavLink href="/developer" current={section === "developer"}>Developers</NavLink>
            <NavLink href="/admin" current={section === "admin"}>Staff</NavLink>
          </nav>
          <div class="userbox">
            {user ? (
              <>
                <img class="avatar" src={avatarUrl(user.githubId)} alt="" width="32" height="32" />
                <span class="user-name">
                  {user.login}
                  {user.staff ? " " : ""}
                  {user.staff ? <span class="badge badge-info">{user.role}</span> : null}
                </span>
                <form method="post" action="/auth/logout">
                  <button class="btn btn-ghost" type="submit">Sign out</button>
                </form>
              </>
            ) : (
              <a class="btn btn-secondary btn-sm" href="/auth/github/login?mode=developer">
                <GitHubIcon /> Sign in with GitHub
              </a>
            )}
          </div>
        </div>
        {section === "admin" || section === "developer" ? (
          <div class="subnav">
            <div class="bar">
              <nav class="nav" aria-label={section === "admin" ? "Staff" : "Developer"}>
                {(section === "admin" ? ADMIN_NAV.filter((n) => !n[2] || user?.admin) : DEV_NAV).map(([href, label]) => (
                  <NavLink href={href} current={active === href}>{label}</NavLink>
                ))}
              </nav>
            </div>
          </div>
        ) : null}
      </header>
      <main id="main">
        <FlashMessage flash={flash} />
        {children}
      </main>
      <footer class="site-footer">
        <div class="bar">
          <span>Memoria Mod Signing &middot; proof of concept</span>
          <span class="footer-links">
            <a href="/pki/root.crt">Root certificate</a>
            <a href="/crl/root.crl">Root CRL</a>
            <a href="/crl/issuing.crl">Issuing CRL</a>
            <a href="/crl/index.json">CRL index</a>
            <a href="/crl/dll-blocklist.json">DLL blocklist</a>
          </span>
        </div>
      </footer>
    </body>
  </html>
);

/** Renders a full document to a Response. JSX text and attributes are escaped by Hono; nothing here uses raw HTML. */
export function renderDocument(node: Child, status = 200, headers: Record<string, string> = {}): Response {
  return new Response("<!DOCTYPE html>" + String(node), {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}
