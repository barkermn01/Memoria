import type { Child, FC, PropsWithChildren } from "hono/jsx";
import type { Flash } from "../util";

// Shared presentational components. Everything user-controlled goes through JSX text/attribute escaping: no raw HTML, ever.

export const Card: FC<PropsWithChildren<{ title?: string; actions?: Child; class?: string }>> = ({ title, actions, class: cls, children }) => (
  <section class={`card${cls ? " " + cls : ""}`}>
    {title || actions ? (
      <div class="card-head">
        {title ? <h2>{title}</h2> : <span />}
        {actions}
      </div>
    ) : null}
    {children}
  </section>
);

export const PageHead: FC<PropsWithChildren<{ title: string; subtitle?: Child }>> = ({ title, subtitle, children }) => (
  <div class="page-head">
    <div>
      <h1>{title}</h1>
      {subtitle ? <p>{subtitle}</p> : null}
    </div>
    {children ? <div class="actions">{children}</div> : null}
  </div>
);

export type Status = "pending" | "approved" | "denied" | "active" | "revoked" | "verified" | "unverified";
const KNOWN: readonly string[] = ["pending", "approved", "denied", "active", "revoked", "verified", "unverified"];
export const StatusBadge: FC<{ status: string; label?: string }> = ({ status, label }) => (
  <span class={`badge badge-${KNOWN.includes(status) ? status : "neutral"}`}>{label ?? status}</span>
);

export const Badge: FC<PropsWithChildren<{ kind?: "info" | "neutral" }>> = ({ kind = "neutral", children }) => <span class={`badge badge-${kind}`}>{children}</span>;

export const FlashMessage: FC<{ flash: Flash | null | undefined }> = ({ flash }) =>
  flash ? (
    <div class={`flash flash-${flash.kind}`} role={flash.kind === "error" ? "alert" : "status"}>
      <p>{flash.message}</p>
    </div>
  ) : null;

export const Alert: FC<PropsWithChildren<{ kind?: "danger" | "warn" | "info" }>> = ({ kind = "info", children }) => (
  <div class={`alert alert-${kind}`} role={kind === "danger" ? "alert" : undefined}>
    <div>{children}</div>
  </div>
);

export const EmptyState: FC<PropsWithChildren<{ title: string }>> = ({ title, children }) => (
  <div class="empty">
    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M4 7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z" />
      <path d="M4 12h4l1.5 2.5h5L16 12h4" />
    </svg>
    <h3>{title}</h3>
    <div>{children}</div>
  </div>
);

export const Table: FC<PropsWithChildren<{ headers: string[]; caption?: string }>> = ({ headers, caption, children }) => (
  <div class="table-wrap">
    <table>
      {caption ? <caption class="sr-only">{caption}</caption> : null}
      <thead>
        <tr>{headers.map((h) => (h ? <th scope="col">{h}</th> : <th scope="col"><span class="sr-only">Actions</span></th>))}</tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  </div>
);

/** Label + control + hint + inline validation error, wired together with aria-describedby. */
export const Field: FC<
  PropsWithChildren<{ id: string; label: string; required?: boolean; hint?: Child; error?: string | null; class?: string }>
> = ({ id, label, required, hint, error, class: cls, children }) => (
  <div class={`field${cls ? " " + cls : ""}`}>
    <label for={id}>
      {label}
      {required ? <span class="req" aria-hidden="true"> *</span> : null}
    </label>
    {children}
    {hint ? <p class="hint" id={`${id}-hint`}>{hint}</p> : null}
    {error ? <p class="field-error" id={`${id}-error`}>{error}</p> : null}
  </div>
);

/** aria-describedby / aria-invalid attributes for a control rendered inside <Field>. */
export const describe = (id: string, hasHint: boolean, error?: string | null) => ({
  "aria-describedby": [hasHint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ") || undefined,
  "aria-invalid": error ? "true" : undefined,
});

export const fmtDate = (iso: string | null | undefined): string => {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
};

export const shortId = (id: string) => id.slice(0, 8);
