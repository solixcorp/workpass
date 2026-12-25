import { Hono, type Context } from "hono";
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { appActivityVisibility } from "../security/delegated-rbac";
import { getApplication } from "./store";
import { fieldLabel } from "./activity-labels";
import { appEventsSql, appLogSql, appOpenAccessSql, appPeopleSql, appTotalsSql } from "./activity-queries";
import { APP_RECORD_RETENTION_MS, openDisclosure, type DisclosureChannel } from "./disclosures";

type AppContext = Context<{ Bindings: Env }, "/applications/:slug/usage" | "/applications/:slug/disclosures">;
const DAY = 86_400_000;
const PAGE_SIZE = 20;
const PAGE_SIZES = [20, 50, 100];

async function appAndActor(context: AppContext) {
  context.header("Cache-Control", "no-store");
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const app = await getApplication(context.env, context.req.param("slug"));
  if (!app) return context.json({ error: "앱을 찾을 수 없어요." }, 404);
  const subjects = [`app:${app.id}`];
  if (app.binding) subjects.push(`${app.protocol}:${app.binding}`);
  // A portal bookmark can point to this installation's reverse proxy. The
  // path names the gateway registration explicitly, even when the slugs differ.
  const launchUrl = app.launchUrl ? URL.parse(app.launchUrl) : null;
  if (launchUrl?.origin === new URL(context.env.AUTH_BASE_URL).origin) {
    const gatewaySlug = /^\/api\/gateway\/proxy\/([a-z0-9-]+)(?:\/|$)/.exec(launchUrl.pathname)?.[1];
    if (gatewaySlug) subjects.push(`gateway:${gatewaySlug}`);
  }
  return { app, actor, visibility: appActivityVisibility(actor.roles), subjects };
}

function pageOf(value: string | undefined): number {
  return Math.min(100_000, /^\d+$/.test(value ?? "") ? Math.max(1, Number(value)) : 1);
}

type Totals = { people7: number; people30: number; signIns30: number; openings30: number; lastAt: string | null };
type Person = { id: string; name: string; email: string; lastAt: string | null; firstAt: string | null; count: number;
  method: string | null; ip: string | null; country: string | null; region: string | null; city: string | null; device: string | null };

export const appActivityRoutes = new Hono<{ Bindings: Env }>();

appActivityRoutes.get("/applications/:slug/usage", async (context) => {
  const scope = await appAndActor(context);
  if (scope instanceof Response) return scope;
  const { app, visibility, subjects } = scope;
  const db = context.env.DB;
  const now = Date.now();
  const clientId = app.protocol === "oidc" ? app.binding : null;
  const person = context.req.query("person") || null;
  if (person && !visibility.people) return context.json({ error: "사용자별 기록을 볼 수 없어요." }, 403);
  const base = [JSON.stringify(subjects), app.createdAt, null, clientId] as const;
  const totalsQuery = db.prepare(appTotalsSql).bind(...base, new Date(now - 7 * DAY).toISOString(), new Date(now - 30 * DAY).toISOString());
  const page = pageOf(context.req.query("page"));
  if (!visibility.people) {
    const totals = await totalsQuery.first<Totals>();
    return context.json({ visibility, totals: { ...totals, lastAt: null }, people: [], events: [], page, total: 0, clientId: null });
  }

  const args = [base[0], base[1], person, clientId] as const;
  const search = context.req.query("q")?.trim().slice(0, 128).toLowerCase() ?? "";
  const [totals, people, events] = await Promise.all([
    totalsQuery.first<Totals>(),
    db.prepare(appPeopleSql).bind(...args, search, PAGE_SIZE, (page - 1) * PAGE_SIZE).all<Person & { total: number }>(),
    // The last few of one person, for their dialog; the app's own are in the log.
    person ? db.prepare(appEventsSql).bind(...args).all() : { results: [] },
  ]);
  const shown = people.results.map(({ total: _total, ...row }) => row);
  const openAccess = shown.length ? (await db.prepare(appOpenAccessSql).bind(
    JSON.stringify(shown.map((row) => row.id)), clientId, new Date(now).toISOString(),
    JSON.stringify([...subjects, `app:${app.slug}`]), app.protocol === "saml" ? app.binding : null,
  ).all<{ id: string; kind: "token" | "consent" | "grant" | "session"; count: number; grantIds: string }>()).results : [];
  return context.json({ visibility, totals, page, total: people.results[0]?.total ?? 0, clientId,
    people: shown.map((row) => {
      const access = openAccess.filter((entry) => entry.id === row.id);
      const grants = visibility.values ? access.find((entry) => entry.kind === "grant") : undefined;
      return { ...row, access: Object.fromEntries(access.map((entry) => [entry.kind, entry.count])),
        ...(grants ? { grantIds: JSON.parse(grants.grantIds) as string[] } : {}) };
    }), events: events.results });
});

const LOG_KINDS = ["opening", "authorization", "issuance", "autofill", "refused"];

/** Every use and refusal of the app, page by page: the log tab. */
appActivityRoutes.get("/applications/:slug/log", async (context) => {
  const scope = await appAndActor(context);
  if (scope instanceof Response) return scope;
  const { app, visibility, subjects } = scope;
  if (!visibility.people) return context.json({ error: "사용자별 기록을 볼 수 없어요." }, 403);
  const page = pageOf(context.req.query("page"));
  const asked = Number(context.req.query("size"));
  const size = PAGE_SIZES.includes(asked) ? asked : PAGE_SIZE;
  const kind = context.req.query("kind") ?? "";
  const search = context.req.query("q")?.trim().slice(0, 128).toLowerCase() ?? "";
  const rows = await context.env.DB.prepare(appLogSql).bind(JSON.stringify(subjects), app.createdAt, null, app.protocol === "oidc" ? app.binding : null,
    search, LOG_KINDS.includes(kind) ? kind : "", size, (page - 1) * size).all<Record<string, unknown> & { total: number }>();
  // Past the last page there is no row to carry the count: the first page has it.
  return context.json({ events: rows.results.map(({ total: _total, ...event }) => event), total: rows.results[0]?.total ?? 0, page, size });
});

type DisclosureRow = { subject: string; userId: string; channel: DisclosureChannel; digest: string;
  fields: string; sealedValues: string; firstAt: number; lastAt: number; count: number };

appActivityRoutes.get("/applications/:slug/disclosures", async (context) => {
  const scope = await appAndActor(context);
  if (scope instanceof Response) return scope;
  const { app, actor, visibility, subjects } = scope;
  const db = context.env.DB;
  const person = context.req.query("person");
  const values = context.req.query("values") === "1";
  if ((person && !visibility.people) || (values && (!person || !visibility.values))) {
    return context.json({ error: "이 정보를 볼 수 없어요." }, 403);
  }
  const targets = JSON.stringify(subjects);
  const cutoff = Math.max(Date.parse(app.createdAt) || 0, Date.now() - APP_RECORD_RETENTION_MS);
  if (!person) {
    const summary = await db.prepare(`SELECT d.channel, f.value AS name, max(d.last_at) AS lastAt
      FROM app_disclosures d, json_each(d.fields) f
      WHERE d.subject IN (SELECT value FROM json_each(?)) AND d.last_at >= ?
      GROUP BY d.channel, f.value ORDER BY d.channel, f.value`).bind(targets, cutoff)
      .all<{ channel: DisclosureChannel; name: string; lastAt: number }>();
    return context.json({ fields: summary.results.map(({ channel, name, lastAt }) => ({ channel, name, label: fieldLabel(name),
      ...(visibility.people ? { lastAt: new Date(lastAt).toISOString() } : {}) })) });
  }
  const page = pageOf(context.req.query("page"));
  const rows = await db.prepare(`SELECT subject, user_id AS userId, channel, digest, fields,
    ${values ? "sealed_values" : "''"} AS sealedValues, first_at AS firstAt, last_at AS lastAt, count
    FROM app_disclosures WHERE subject IN (SELECT value FROM json_each(?)) AND user_id = ? AND last_at >= ?
    ORDER BY last_at DESC, channel, digest LIMIT ? OFFSET ?`)
    .bind(targets, person, cutoff, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE).all<DisclosureRow>();
  const records = await Promise.all(rows.results.slice(0, PAGE_SIZE).map(async (row) => {
    const opened = values ? await openDisclosure(context.env, row).catch(() => null) : null;
    return { channel: row.channel, firstAt: new Date(row.firstAt).toISOString(), lastAt: new Date(row.lastAt).toISOString(),
      count: row.count, ...(values && !opened ? { valuesUnavailable: true } : {}),
      fields: (JSON.parse(row.fields) as string[]).map((name) => ({ name, label: fieldLabel(name), ...(opened ? { value: opened[name] } : {}) })) };
  }));
  const openedCount = values ? records.filter((row) => !row.valuesUnavailable).length : 0;
  if (openedCount) {
    await insertAuditEvent(context.env, { id: crypto.randomUUID(), actor_user_id: actor.userId, target_user_id: person,
      event_type: "app.disclosures.values_read", outcome: "success", request_path: context.req.path,
      event_context: { appSlug: app.slug, recordCount: openedCount } });
  }
  return context.json({ records, page, hasMore: rows.results.length > PAGE_SIZE });
});
