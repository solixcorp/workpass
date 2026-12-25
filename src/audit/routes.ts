import { Hono } from "hono";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { verifyAuditEventChain } from "./store";
import { akqlMatch, akqlParse } from "../policies/akql";
import { eventContextFromRow } from "../policies/event-matcher";
import { auditQueryExamples, auditQueryFields, AuditQueryError, compileAuditQuery, ORIGIN_SQL } from "./query";
import { AUDIT_ORIGINS, auditClientGeo, type AuditOrigin } from "./request-context";
import { resolveAuditResources } from "./targets";
import { auditOriginOf, auditRecord, enrichAuditPage, visibleAuditContext, type AuditRow } from "./event-details";
import { AUDIT_NETWORK_JOIN, AUDIT_NETWORK_SQL, auditNetworkRanges } from "./network-query";
import { listPlaces, type Place } from "../security/location-policy";
import { AUDIT_TRACE_SQL, INVALID_TRACE_ID, auditTraceId, normalizeTraceId } from "./trace-code";

export const auditRoutes = new Hono<{ Bindings: Env }>();

type Person = { id: string; name: string; email: string; username: string | null };

/** The authentik-compatible event projection used by AKQL search. */
function eventProjection(row: AuditRow, user: Person | undefined): Record<string, unknown> {
  const eventType = row.event_type;
  return {
    action: eventType,
    event_uuid: row.id,
    app: eventType.split(".")[0] ?? "",
    client_ip: row.client_ip,
    outcome: row.outcome,
    created: row.occurred_at,
    user: user ? { pk: user.id, username: user.username ?? user.email, email: user.email } : null,
    context: eventContextFromRow(visibleAuditContext(row.event_context)),
    request_path: row.request_path,
  };
}

async function peopleOnPage(env: Env, rows: AuditRow[]) {
  const ids = [...new Set(rows.flatMap((row) => {
    const origin = auditOriginOf(auditRecord(row.event_context));
    return [row.actor_user_id, row.target_user_id, origin?.kind === "impersonation" ? origin.id : null];
  }).filter((id): id is string => Boolean(id)))];
  if (!ids.length) return new Map<string, Person>();
  const people = await env.DB.prepare('SELECT id, name, email, username FROM "user" WHERE id IN (SELECT value FROM json_each(?))')
    .bind(JSON.stringify(ids)).all<Person>().then((result) => result.results).catch(() => []);
  return new Map(people.map((person) => [person.id, person]));
}

async function presentEvents(env: Env, rows: AuditRow[], people: Map<string, Person>, detail = false, places?: Place[]) {
  const clientIds = [...new Set(rows.flatMap((row) => {
    const origin = auditOriginOf(auditRecord(row.event_context));
    return origin?.kind === "client" && origin.id && !origin.name ? [origin.id] : [];
  }))];
  const [resources, extras, clients] = await Promise.all([
    resolveAuditResources(env, rows),
    enrichAuditPage(env, rows, detail, places),
    clientIds.length ? env.DB.prepare('SELECT clientId AS id, name FROM "oauthClient" WHERE clientId IN (SELECT value FROM json_each(?))')
      .bind(JSON.stringify(clientIds)).all<{ id: string; name: string | null }>().then((result) => result.results).catch(() => []) : [],
  ]);
  const names = new Map(clients.map((client) => [client.id, client.name]));
  const person = (id: string | null) => {
    const found = id ? people.get(id) : undefined;
    return found ? { name: found.name, email: found.email } : null;
  };
  return rows.map((row, index) => {
    const more = extras[index]!;
    const origin = more.origin;
    const actor = person(row.actor_user_id);
    const name = origin?.kind === "impersonation" && origin.id ? people.get(origin.id)?.name
      : origin?.kind === "admin" ? actor?.name
      : origin?.kind === "client" && origin.id ? names.get(origin.id) : null;
    return {
      ...row, ...more, origin: origin && name && !origin.name ? { ...origin, name } : origin,
      actor, target: person(row.target_user_id), resource: resources.get(row.id) ?? null,
      event_context: visibleAuditContext(row.event_context), client_geo: auditClientGeo(row.event_context), traceId: auditTraceId(row.event_context),
    };
  });
}

auditRoutes.use("/audit-events/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

auditRoutes.use("/audit-events", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

// The verification route is declared before the :eventId route so "verify"
// is not swallowed as an event identifier.
auditRoutes.get("/audit-events/verify", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  // A log too large for one request is walked in passes: each incomplete pass
  // returns nextAfter, and only a complete pass reports verified.
  const after = context.req.query("after");
  if (after !== undefined && !/^[0-9]{1,15}$/.test(after)) {
    return context.json({ error: "after must be a non-negative integer log position" }, 400);
  }
  const verification = await verifyAuditEventChain(context.env, { after: after === undefined ? 0 : Number(after) });
  return context.json({ verification });
});

auditRoutes.get("/audit-events/fields", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  return context.json({ fields: auditQueryFields, examples: auditQueryExamples });
});

auditRoutes.get("/audit-events/:eventId", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;

  const event = await context.env.DB.prepare(
    `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context
     FROM audit_events WHERE id = ?`,
  )
    .bind(context.req.param("eventId"))
    .first<AuditRow>();
  if (!event) return context.json({ error: "Audit event not found" }, 404);
  const [presented] = await presentEvents(context.env, [event], await peopleOnPage(context.env, [event]), true);
  return context.json({ event: presented });
});

auditRoutes.get("/audit-events", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;

  const query = new URL(context.req.url).searchParams;
  const rawLimit = query.get("limit");
  if (rawLimit !== null && (!/^[0-9]+$/.test(rawLimit) || Number(rawLimit) < 1 || Number(rawLimit) > 100)) {
    return context.json({ error: "limit must be an integer between 1 and 100" }, 400);
  }
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  if (query.get("outcome") && !["started", "success", "failure"].includes(query.get("outcome")!)) {
    return context.json({ error: "outcome must be started, success, or failure" }, 400);
  }
  const from = query.get("from");
  const to = query.get("to");
  const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;
  if (
    (from !== null && (!timestampPattern.test(from) || Number.isNaN(Date.parse(from)))) ||
    (to !== null && (!timestampPattern.test(to) || Number.isNaN(Date.parse(to))))
  ) {
    return context.json({ error: "from and to must be valid ISO-8601 timestamps" }, 400);
  }
  if (from && to && Date.parse(from) > Date.parse(to)) {
    return context.json({ error: "from must not be later than to" }, 400);
  }

  const clauses: string[] = [];
  const values: (string | number)[] = [];
  const origin = query.get("origin");
  if (origin !== null) {
    if (!AUDIT_ORIGINS.includes(origin as AuditOrigin["kind"])) return context.json({ error: "Invalid audit origin" }, 400);
    clauses.push(`${ORIGIN_SQL} = ?`);
    values.push(origin);
  }
  const trace = query.get("trace");
  if (trace !== null) {
    const normalized = normalizeTraceId(trace);
    if (!normalized) return context.json({ error: INVALID_TRACE_ID }, 400);
    clauses.push(`${AUDIT_TRACE_SQL} = ?`);
    values.push(normalized);
  }
  const advanced = query.get("query");
  let withNetwork = "";
  let networkParams: string[] = [];
  let places: Place[] | undefined;
  if (advanced !== null) {
    try {
      const compiled = compileAuditQuery(advanced);
      clauses.push(compiled.sql);
      values.push(...compiled.params);
      if (compiled.sql.includes(AUDIT_NETWORK_SQL)) {
        withNetwork = AUDIT_NETWORK_JOIN;
        places = await listPlaces(context.env, true);
        networkParams = [auditNetworkRanges(places)];
      }
    } catch (error) {
      if (error instanceof AuditQueryError) return context.json({ error: error.message, position: error.position, detail: error.detail }, 400);
      throw error;
    }
  }
  const ip = query.get("ip");
  if (ip) { clauses.push("client_ip = ?"); values.push(ip); }
  const country = query.get("country");
  if (country) { clauses.push("CASE WHEN json_valid(event_context) THEN json_extract(event_context, '$.geo.country') END = ?"); values.push(country); }
  const exactFilters = [
    ["actorUserId", "actor_user_id"],
    ["targetUserId", "target_user_id"],
    ["eventType", "event_type"],
    ["outcome", "outcome"],
  ] as const;
  for (const [parameter, column] of exactFilters) {
    const value = query.get(parameter);
    if (value) {
      clauses.push(`${column} = ?`);
      values.push(value);
    }
  }
  for (const [value, operator] of [[from, ">="], [to, "<="]] as const) {
    if (value) {
      clauses.push(`occurred_at ${operator} ?`);
      values.push(new Date(value).toISOString());
    }
  }

  // Everything done by or to one user.
  const involved = query.get("userId");
  if (involved) {
    clauses.push("(actor_user_id = ? OR target_user_id = ?)");
    values.push(involved, involved);
  }

  // A family of events by prefix (for example `authentication.`), and a plain
  // text match over the type, the path and the address.
  const prefix = query.get("eventPrefix");
  if (prefix) {
    if (!/^[a-z0-9_.]{1,64}$/.test(prefix)) return context.json({ error: "eventPrefix is not valid" }, 400);
    clauses.push("event_type LIKE ?");
    values.push(`${prefix}%`);
  }
  const text = query.get("q");
  if (text) {
    const like = `%${text.slice(0, 100).replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    clauses.push("(event_type LIKE ? ESCAPE '\\' OR request_path LIKE ? ESCAPE '\\' OR client_ip LIKE ? ESCAPE '\\')");
    values.push(like, like, like);
  }

  const search = query.get("search");
  if (search !== null) {
    try { akqlParse(search); } catch (error) {
      return context.json({ error: error instanceof Error ? error.message : "invalid AKQL search" }, 400);
    }
  }

  // Page-numbered reading (`page`, 1-based) with a total; the cursor stays for
  // callers that walk the log in order.
  const rawPage = query.get("page");
  if (rawPage !== null && (!/^[0-9]+$/.test(rawPage) || Number(rawPage) < 1 || Number(rawPage) * limit > 100_000)) {
    return context.json({ error: "page must be a positive integer within the first 100000 events" }, 400);
  }
  const page = rawPage === null ? null : Number(rawPage);
  const filterWhere = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const filterValues = [...values];

  const cursor = query.get("cursor");
  if (cursor && page === null) {
    const cursorEvent = await context.env.DB.prepare(
      "SELECT occurred_at, id FROM audit_events WHERE id = ?",
    )
      .bind(cursor)
      .first<{ occurred_at: string; id: string }>();
    if (!cursorEvent) return context.json({ error: "Invalid audit cursor" }, 400);
    clauses.push("(occurred_at < ? OR (occurred_at = ? AND id < ?))");
    values.push(cursorEvent.occurred_at, cursorEvent.occurred_at, cursorEvent.id);
  }

  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const total = page === null ? null : (await context.env.DB.prepare(`SELECT COUNT(*) AS n FROM audit_events ${withNetwork} ${filterWhere}`)
    .bind(...networkParams, ...filterValues).first<{ n: number }>())?.n ?? 0;
  const rows = await context.env.DB.prepare(
    `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path,
            client_ip, event_context
     FROM audit_events ${withNetwork} ${where} ORDER BY occurred_at DESC, id DESC LIMIT ?${page === null ? "" : " OFFSET ?"}`,
  )
    .bind(...networkParams, ...values, limit + 1, ...(page === null ? [] : [(page - 1) * limit]))
    .all<AuditRow>();

  const hasMore = rows.results.length > limit;
  let events = rows.results.slice(0, limit);
  const people = await peopleOnPage(context.env, events);
  // The AKQL search filter applies to the fetched page (a bounded deviation
  // from authentik's server-side search pagination).
  if (search !== null) {
    events = events.filter((row) => akqlMatch(search, eventProjection(row, people.get(row.actor_user_id ?? ""))));
  }
  const lastEvent = rows.results[Math.min(rows.results.length, limit) - 1];
  return context.json({
    events: await presentEvents(context.env, events, people, false, places),
    limit,
    ...(page === null ? {} : { page, total }),
    nextCursor: hasMore && lastEvent ? lastEvent.id : null,
  });
});
