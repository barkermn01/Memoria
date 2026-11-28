import type { Context } from "hono";
import type { Child } from "hono/jsx";
import type { AppEnv } from "../app";
import { Layout, renderDocument, type Section } from "./layout";

export interface ViewOptions {
  title: string;
  section: Section;
  /** href of the highlighted sub-navigation entry */
  active?: string;
  turnstile?: boolean;
  status?: number;
}

/** Renders a page inside the shared layout with the signed-in user and any flash message of this request. */
export function view(c: Context<AppEnv>, o: ViewOptions, body: Child): Response {
  return renderDocument(
    <Layout title={o.title} user={c.get("user")} flash={c.get("flash")} section={o.section} active={o.active} turnstile={o.turnstile}>
      {body}
    </Layout>,
    o.status ?? 200,
  );
}
