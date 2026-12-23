/**
 * Inbound SCIM 2.0 (RFC 7644) server: workforce systems (an HR platform or a
 * parent identity provider) provision users INTO this platform. This is the
 * deliberate counterpart of the outbound SCIM client, and it preserves the
 * platform's credential posture: a provisioned user has NO password, so a
 * system-created account cannot sign in until an operator sets one.
 *
 * Bearer-token protected (INBOUND_SCIM_BEARER_TOKEN of at least 32
 * characters with ENABLE_INBOUND_SCIM=true; otherwise every path is 404),
 * audited per operation, and deletes deactivate (ban) rather than destroy:
 * the user remains for audit and re-activation. Administrator accounts are
 * out of reach (email, active, delete), and SCIM lifts only the bans it set.
 */

import { Hono } from "hono";
import type { Context } from "hono";
import type { Env } from "../env";
import { constantTimeTokenMatches } from "../security/tokens";
import { auditStandaloneOperation } from "../audit/store";
import {
  getObjectAttributes,
  parseAttributesInput,
  setObjectAttributes,
  type AttributeValue,
} from "../objects/attributes";
import { scheduleScimAttributeSync } from "./executor";
import { emitAttributeChangedEvent } from "../ssf/attribute-events";

export const inboundScimRoutes = new Hono<{ Bindings: Env }>();

const USER_SCHEMAS = ["urn:ietf:params:scim:schemas:core:2.0:User"];
const LIST_SCHEMAS = ["urn:ietf:params:scim:api:messages:2.0:ListResponse"];
/**
 * Custom object attributes travel as one SCIM extension schema: the schema
 * URN carries a flat object of primitive values validated by the same
 * bounds as the admin attributes API.
 */
const CUSTOM_ATTRIBUTES_URN = "urn:solixcorp:scim:1.0:CustomAttributes";

interface ScimUserRow {
  id: string;
  name: string;
  email: string;
  username: string | null;
  /** SQLite boolean: 0/1 from (banned IS NULL OR banned = 0). */
  active: number;
  role: string | null;
}

function scimConfig(env: Env): { ok: boolean } {
  return {
    ok: env.ENABLE_INBOUND_SCIM === "true" &&
      typeof env.INBOUND_SCIM_BEARER_TOKEN === "string" &&
      env.INBOUND_SCIM_BEARER_TOKEN.length >= 32,
  };
}

function unauthorized(context: Context<{ Bindings: Env }>): Response {
  context.header("WWW-Authenticate", 'Bearer realm="scim"');
  return Response.json(
    { schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: "401", detail: "Authentication required" },
    { status: 401 },
  );
}

async function requireScimToken(context: Context<{ Bindings: Env }>): Promise<Response | null> {
  const authorization = context.req.header("authorization") ?? "";
  const provided = authorization.startsWith("Bearer ") ? authorization.slice("Bearer ".length) : "";
  if (!provided || !constantTimeTokenMatches(provided, context.env.INBOUND_SCIM_BEARER_TOKEN!)) {
    return unauthorized(context);
  }
  return null;
}

function userToScim(row: ScimUserRow, attributes?: Record<string, AttributeValue>): Record<string, unknown> {
  const hasAttributes = attributes !== undefined && Object.keys(attributes).length > 0;
  return {
    schemas: hasAttributes ? [...USER_SCHEMAS, CUSTOM_ATTRIBUTES_URN] : USER_SCHEMAS,
    id: row.id,
    userName: row.username ?? row.email,
    name: { formatted: row.name },
    emails: [{ value: row.email, primary: true, type: "work" }],
    active: row.active === 1,
    ...(hasAttributes ? { [CUSTOM_ATTRIBUTES_URN]: attributes } : {}),
    meta: { resourceType: "User" },
  };
}

/** Extract a validated attribute set from the extension, or null to leave it untouched. */
function parseCustomAttributes(body: Record<string, unknown>): { ok: true; attributes: Record<string, AttributeValue> | null } | { ok: false; error: string } {
  if (!Object.hasOwn(body, CUSTOM_ATTRIBUTES_URN)) return { ok: true, attributes: null };
  const parsed = parseAttributesInput(body[CUSTOM_ATTRIBUTES_URN]);
  if (!parsed.ok) return parsed;
  return { ok: true, attributes: parsed.attributes };
}

async function replaceScimAttributes(env: Env, userId: string, attributes: Record<string, AttributeValue>): Promise<void> {
  const previous = (await getObjectAttributes(env, "user", userId)).attributes;
  const keys = new Set([...Object.keys(previous), ...Object.keys(attributes)]);
  const changedKeys = [...keys].filter((key) =>
    Object.hasOwn(previous, key) !== Object.hasOwn(attributes, key) || previous[key] !== attributes[key]);
  if (changedKeys.length === 0) return;
  await setObjectAttributes(env, "user", userId, attributes, null);
  await scheduleScimAttributeSync(env, userId).catch(() => undefined);
  await emitAttributeChangedEvent(env, { objectType: "user", objectId: userId, changedKeys }).catch(() => undefined);
}

async function loadUser(env: Env, id: string): Promise<ScimUserRow | null> {
  const row = await env.DB.prepare(
    `SELECT id, name, email, username, (banned IS NULL OR banned = 0) AS active, role
     FROM "user" WHERE id = ? LIMIT 1`,
  ).bind(id).first<ScimUserRow>();
  return row ?? null;
}

async function findUserByEmail(env: Env, email: string): Promise<ScimUserRow | null> {
  const row = await env.DB.prepare(
    `SELECT id, name, email, username, (banned IS NULL OR banned = 0) AS active, role
     FROM "user" WHERE lower(email) = lower(?) LIMIT 1`,
  ).bind(email).first<ScimUserRow>();
  return row ?? null;
}

type ScimErrorStatus = "400" | "403" | "404" | "409";

function scimError(status: ScimErrorStatus, detail: string): Response {
  return Response.json(
    { schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status, detail },
    { status: Number(status) },
  );
}

function isAdministrator(row: ScimUserRow): boolean {
  return typeof row.role === "string" && row.role.split(",").some((role) => role.trim() === "admin");
}

/**
 * The bearer token belongs to an outside system; it must never be a path to
 * an administrator's sign-in identity or account state. Those changes stay
 * with the platform's own administrators.
 */
function administratorRefusal(): Response {
  return scimError("403", "Administrator accounts cannot be changed through SCIM");
}

/**
 * Deactivate as SCIM: the ban is recorded as SCIM's so that only SCIM's own
 * deactivations can later be lifted by SCIM. An account already banned by
 * another path stays owned by that path.
 */
async function scimDeactivate(env: Env, userId: string, now: string): Promise<void> {
  const banned = await env.DB.prepare(
    `UPDATE "user" SET banned = 1, updatedAt = ? WHERE id = ? AND COALESCE(banned, 0) = 0`,
  ).bind(now, userId).run();
  // >= 1: some SQLite runtimes count the rows the ban triggers touch.
  if ((banned.meta.changes ?? 0) >= 1) {
    await env.DB.prepare(
      "INSERT INTO scim_deactivations (user_id, deactivated_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET deactivated_at = excluded.deactivated_at",
    ).bind(userId, now).run();
  }
}

/** Lift a ban only when SCIM applied it; the ownership trigger clears the record. */
async function scimReactivate(env: Env, userId: string, now: string): Promise<void> {
  await env.DB.prepare(
    `UPDATE "user" SET banned = 0, updatedAt = ? WHERE id = ? AND banned = 1
       AND EXISTS (SELECT 1 FROM scim_deactivations WHERE user_id = ?)`,
  ).bind(now, userId, userId).run();
  // Without the trigger (a schema not yet migrated) the row is removed here.
  await env.DB.prepare(
    `DELETE FROM scim_deactivations WHERE user_id = ? AND EXISTS (SELECT 1 FROM "user" WHERE id = ? AND COALESCE(banned, 0) = 0)`,
  ).bind(userId, userId).run();
}

/**
 * A provisioning system can write any address. Until someone confirms it the
 * address is unverified, links issued to the old one are void, and the
 * self-service password link refuses to mail it.
 */
async function recordScimEmailChange(env: Env, userId: string, email: string, now: string): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`UPDATE "user" SET emailVerified = 0 WHERE id = ?`).bind(userId),
    env.DB.prepare("UPDATE account_activation_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL").bind(now, userId),
    env.DB.prepare(
      `INSERT INTO unconfirmed_email_changes (user_id, email, source, changed_at) VALUES (?, ?, 'scim', ?)
       ON CONFLICT(user_id) DO UPDATE SET email = excluded.email, source = excluded.source, changed_at = excluded.changed_at`,
    ).bind(userId, email, now),
  ]);
}

interface ParsedNewUser {
  email: string;
  name: string;
  username: string | null;
}

function parseNewUser(body: Record<string, unknown>): ParsedNewUser | null {
  const userName = typeof body.userName === "string" ? body.userName.trim() : "";
  const nameObject = (body.name ?? {}) as { formatted?: unknown; givenName?: unknown; familyName?: unknown };
  const name = typeof nameObject.formatted === "string" && nameObject.formatted.trim()
    ? nameObject.formatted.trim()
    : typeof body.displayName === "string" && body.displayName.trim() ? body.displayName.trim() : "";
  const emails = Array.isArray(body.emails) ? body.emails : [];
  const primaryEmail = emails
    .map((entry) => (entry && typeof entry === "object" && typeof (entry as { value?: unknown }).value === "string"
      ? ((entry as { value: string }).value.trim())
      : typeof entry === "string" ? entry.trim() : ""))
    .find((value) => value.length > 0) ?? "";
  const email = primaryEmail || userName;
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !name) return null;
  return { email, name, username: userName || null };
}

function audit(context: Context<{ Bindings: Env }>, operation: string, path: string, body: () => Promise<{ response: Response; actorUserId?: string; targetUserId?: string }>): Promise<Response> {
  return auditStandaloneOperation(context.env, operation, path, body);
}

const SCIM_PATH = "/scim/v2";

inboundScimRoutes.use(`${SCIM_PATH}/*`, async (context, next) => {
  // Disabled or under-configured: the endpoint does not exist, so the
  // integrations console's "off" is what a caller actually sees.
  if (!scimConfig(context.env).ok) return context.notFound();
  // RFC 7644 §4: discovery endpoints are unauthenticated.
  if (!new URL(context.req.url).pathname.startsWith(`${SCIM_PATH}/ServiceProviderConfig`)) {
    const denied = await requireScimToken(context);
    if (denied) return denied;
  }
  context.header("Cache-Control", "no-store");
  return next();
});

inboundScimRoutes.get(`${SCIM_PATH}/ServiceProviderConfig`, (context) =>
  context.json({
    schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
    patch: { supported: true },
    filter: { supported: true, maxResults: 200 },
    bulk: { supported: false, maxOperations: 0, maxSize: 0 },
    authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer token", description: "Static bearer token" }],
  }));

inboundScimRoutes.get(`${SCIM_PATH}/Users`, async (context) => {
  const url = new URL(context.req.url);
  const filter = url.searchParams.get("filter") ?? "";
  const eqMatch = /^userName\s+eq\s+"([^"]+)"$/.exec(filter.trim()) ?? /^emails?\s+eq\s+"([^"]+)"$/.exec(filter.trim());
  const startIndex = Math.max(1, Number(url.searchParams.get("startIndex") ?? "1") || 1);
  const count = Math.min(200, Math.max(1, Number(url.searchParams.get("count") ?? "100") || 100));
  const rows = eqMatch
    ? await context.env.DB.prepare(
      `SELECT id, name, email, username, (banned IS NULL OR banned = 0) AS active
       FROM "user" WHERE lower(username) = lower(?) OR lower(email) = lower(?)
       ORDER BY createdAt ASC LIMIT ? OFFSET ?`,
    ).bind(eqMatch[1]!, eqMatch[1]!, count, startIndex - 1).all<ScimUserRow>()
    : await context.env.DB.prepare(
      `SELECT id, name, email, username, (banned IS NULL OR banned = 0) AS active
       FROM "user" ORDER BY createdAt ASC LIMIT ? OFFSET ?`,
    ).bind(count, startIndex - 1).all<ScimUserRow>();
  return context.json({
    schemas: LIST_SCHEMAS,
    totalResults: rows.results.length,
    startIndex,
    itemsPerPage: count,
    Resources: await Promise.all(rows.results.map(async (row) => {
      const { attributes } = await getObjectAttributes(context.env, "user", row.id);
      return userToScim(row, attributes);
    })),
  });
});

inboundScimRoutes.get(`${SCIM_PATH}/Users/:id`, async (context) => {
  const row = await loadUser(context.env, context.req.param("id"));
  if (!row) return scimError("404", "User not found");
  const { attributes } = await getObjectAttributes(context.env, "user", row.id);
  return context.json(userToScim(row, attributes));
});

inboundScimRoutes.post(`${SCIM_PATH}/Users`, async (context) => {
  let body: Record<string, unknown>;
  try {
    body = (await context.req.json()) as Record<string, unknown>;
  } catch {
    return scimError("400", "The request body must be a SCIM User resource");
  }
  const parsed = parseNewUser(body);
  if (!parsed) {
    return scimError("400", "userName (an email) and a display name are required");
  }
  const attributes = parseCustomAttributes(body);
  if (!attributes.ok) return scimError("400", attributes.error);
  return audit(context, "scim.inbound.user.create", `${SCIM_PATH}/Users`, async () => {
    const existing = await findUserByEmail(context.env, parsed.email);
    if (existing) {
      return { response: scimError("409", "A user with this email already exists") };
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await context.env.DB.prepare(
      `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt, username, role)
       VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
    ).bind(id, parsed.name, parsed.email, now, now, parsed.username, "user").run();
    if (attributes.attributes !== null) {
      await setObjectAttributes(context.env, "user", id, attributes.attributes, null);
      await scheduleScimAttributeSync(context.env, id).catch(() => undefined);
      await emitAttributeChangedEvent(context.env, {
        objectType: "user",
        objectId: id,
        changedKeys: Object.keys(attributes.attributes),
      }).catch(() => undefined);
    }
    const row = await loadUser(context.env, id);
    const stored = await getObjectAttributes(context.env, "user", id);
    // A provisioned user must NEVER carry a credential from the source system.
    const response = Response.json(userToScim(row!, stored.attributes), { status: 201 });
    return { response, targetUserId: id };
  });
});

inboundScimRoutes.put(`${SCIM_PATH}/Users/:id`, async (context) => {
  let body: Record<string, unknown>;
  try {
    body = (await context.req.json()) as Record<string, unknown>;
  } catch {
    return scimError("400", "The request body must be a SCIM User resource");
  }
  const parsed = parseNewUser(body);
  const active = typeof body.active === "boolean" ? body.active : null;
  const attributes = parseCustomAttributes(body);
  if (!attributes.ok) return scimError("400", attributes.error);
  return audit(context, "scim.inbound.user.put", `${SCIM_PATH}/Users/${context.req.param("id")}`, async () => {
    const row = await loadUser(context.env, context.req.param("id"));
    if (!row) return { response: scimError("404", "User not found") };
    const newEmail = parsed !== null && parsed.email.toLowerCase() !== row.email.toLowerCase() ? parsed.email : null;
    const emailChanged = newEmail !== null;
    const activeChanged = active !== null && active !== (row.active === 1);
    if (isAdministrator(row) && (emailChanged || activeChanged)) return { response: administratorRefusal() };
    if (newEmail !== null) {
      const clash = await findUserByEmail(context.env, newEmail);
      if (clash) return { response: scimError("409", "A user with this email already exists") };
    }
    const now = new Date().toISOString();
    await context.env.DB.prepare(
      `UPDATE "user" SET name = ?, email = ?, updatedAt = ? WHERE id = ?`,
    ).bind(
      parsed?.name ?? row.name,
      parsed?.email ?? row.email,
      now,
      row.id,
    ).run();
    if (newEmail !== null) await recordScimEmailChange(context.env, row.id, newEmail, now);
    if (active === false) await scimDeactivate(context.env, row.id, now);
    else if (active === true && row.active !== 1) await scimReactivate(context.env, row.id, now);
    if (attributes.attributes !== null) {
      // Full-resource semantics: the extension replaces the whole set (an
      // empty extension clears it, matching RFC 7644 full replacement).
      await replaceScimAttributes(context.env, row.id, attributes.attributes);
    }
    const updated = await loadUser(context.env, row.id);
    const stored = await getObjectAttributes(context.env, "user", row.id);
    return { response: Response.json(userToScim(updated!, stored.attributes)), targetUserId: row.id };
  });
});

inboundScimRoutes.patch(`${SCIM_PATH}/Users/:id`, async (context) => {
  let body: { Operations?: Array<{ op?: unknown; path?: unknown; value?: unknown }> };
  try {
    body = (await context.req.json()) as typeof body;
  } catch {
    return scimError("400", "The request body must be a SCIM PatchOp");
  }
  return audit(context, "scim.inbound.user.patch", `${SCIM_PATH}/Users/${context.req.param("id")}`, async () => {
    const row = await loadUser(context.env, context.req.param("id"));
    if (!row) return { response: scimError("404", "User not found") };
    let active: boolean | null = null;
    let attributesPatch: Record<string, AttributeValue> | null | undefined = undefined;
    for (const operation of body.Operations ?? []) {
      if (operation.op !== "replace" && operation.op !== "Replace" && operation.op !== "remove" && operation.op !== "Remove") continue;
      if (operation.path === "active" && typeof operation.value === "boolean") {
        active = operation.value;
      } else if ((operation.path === undefined || operation.path === null) &&
        typeof (operation.value as { active?: unknown })?.active === "boolean") {
        active = (operation.value as { active: boolean }).active;
      } else if (operation.path === CUSTOM_ATTRIBUTES_URN) {
        if (operation.op === "remove" || operation.op === "Remove") {
          // Removing the extension clears the whole attribute set.
          attributesPatch = {};
        } else {
          const parsed = parseCustomAttributes({ [CUSTOM_ATTRIBUTES_URN]: operation.value });
          if (!parsed.ok) return { response: scimError("400", parsed.error) };
          attributesPatch = parsed.attributes;
        }
      }
    }
    if (active === null && attributesPatch === undefined) {
      return { response: scimError("400", "Only active replacement is supported") };
    }
    if (active !== null && active !== (row.active === 1) && isAdministrator(row)) {
      return { response: administratorRefusal() };
    }
    const now = new Date().toISOString();
    if (active === false) await scimDeactivate(context.env, row.id, now);
    else if (active === true && row.active !== 1) await scimReactivate(context.env, row.id, now);
    if (attributesPatch !== undefined && attributesPatch !== null) {
      await replaceScimAttributes(context.env, row.id, attributesPatch);
    }
    const updated = await loadUser(context.env, row.id);
    const stored = await getObjectAttributes(context.env, "user", row.id);
    return { response: Response.json(userToScim(updated!, stored.attributes)), targetUserId: row.id };
  });
});

// SCIM DELETE deactivates rather than destroys: the account is retained for
// audit history and can be re-activated by the same provisioning system.
inboundScimRoutes.delete(`${SCIM_PATH}/Users/:id`, async (context) => {
  return audit(context, "scim.inbound.user.delete", `${SCIM_PATH}/Users/${context.req.param("id")}`, async () => {
    const row = await loadUser(context.env, context.req.param("id"));
    if (!row) return { response: scimError("404", "User not found") };
    if (isAdministrator(row)) return { response: administratorRefusal(), targetUserId: row.id };
    await scimDeactivate(context.env, row.id, new Date().toISOString());
    return { response: new Response(null, { status: 204 }), targetUserId: row.id };
  });
});
