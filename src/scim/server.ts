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
import { noteAuditClient } from "../audit/request-context";
import {
  getObjectAttributes,
  parseAttributesInput,
  setObjectAttributes,
  type AttributeValue,
} from "../objects/attributes";
import { scheduleScimAttributeSync, scheduleScimDeactivation } from "./executor";
import { appSessionSnapshot, logoutUserFromApps } from "../oauth/app-logout";
import { emitAttributeChangedEvent } from "../ssf/attribute-events";
import { inboundScimEnabled } from "../users/profile-lock";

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
  usernameSelfAssigned: number;
  /** SQLite boolean: 0/1 from (banned IS NULL OR banned = 0). */
  active: number;
  role: string | null;
}

const scimUsername = "COALESCE(CASE WHEN profile_username_self_assigned = 0 THEN username END, email)";

function unauthorized(): Response {
  return Response.json(
    { schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: "401", detail: "Authentication required" },
    { status: 401, headers: { "WWW-Authenticate": 'Bearer realm="scim"', "Content-Type": "application/scim+json; charset=utf-8" } },
  );
}

async function requireScimToken(context: Context<{ Bindings: Env }>): Promise<Response | null> {
  const authorization = context.req.header("authorization") ?? "";
  const provided = authorization.startsWith("Bearer ") ? authorization.slice("Bearer ".length) : "";
  if (!provided || !constantTimeTokenMatches(provided, context.env.INBOUND_SCIM_BEARER_TOKEN!)) {
    return unauthorized();
  }
  return null;
}

function userToScim(row: ScimUserRow, attributes?: Record<string, AttributeValue>): Record<string, unknown> {
  const hasAttributes = attributes !== undefined && Object.keys(attributes).length > 0;
  return {
    schemas: hasAttributes ? [...USER_SCHEMAS, CUSTOM_ATTRIBUTES_URN] : USER_SCHEMAS,
    id: row.id,
    userName: (row.usernameSelfAssigned ? null : row.username) ?? row.email,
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
    `SELECT id, name, email, username, profile_username_self_assigned AS usernameSelfAssigned, (banned IS NULL OR banned = 0) AS active, role
     FROM "user" WHERE id = ? LIMIT 1`,
  ).bind(id).first<ScimUserRow>();
  return row ?? null;
}

async function findUserByEmail(env: Env, email: string): Promise<{ id: string } | null> {
  const row = await env.DB.prepare(
    `SELECT id FROM "user" WHERE lower(email) = lower(?) LIMIT 1`,
  ).bind(email).first<{ id: string }>();
  return row ?? null;
}

type ScimErrorStatus = "400" | "403" | "404" | "409";

function scimError(status: ScimErrorStatus, detail: string): Response {
  return Response.json(
    { schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status, detail },
    { status: Number(status) },
  );
}

function identifierConflict(error: unknown): Response {
  if (error instanceof Error && /profile (?:email|username) conflict|UNIQUE constraint failed: user\.(?:email|username)\b/i.test(error.message)) {
    return scimError("409", "The user's email or userName conflicts with an existing or reserved identifier");
  }
  throw error;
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
  const snapshot = await appSessionSnapshot(env, userId).catch(() => null);
  const banned = await env.DB.prepare(
    `UPDATE "user" SET banned = 1, updatedAt = ? WHERE id = ? AND COALESCE(banned, 0) = 0`,
  ).bind(now, userId).run();
  // >= 1: some SQLite runtimes count the rows the ban triggers touch.
  if ((banned.meta.changes ?? 0) >= 1) {
    await env.DB.prepare(
      "INSERT INTO scim_deactivations (user_id, deactivated_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET deactivated_at = excluded.deactivated_at",
    ).bind(userId, now).run();
    if (snapshot) await logoutUserFromApps(env, userId, { reason: "SCIM deactivation", snapshot });
    await env.DB.prepare("DELETE FROM oauth1_access_tokens WHERE user_id = ?").bind(userId).run().catch(() => undefined);
    await scheduleScimDeactivation(env, userId).catch((error) => console.error("SCIM deactivation scheduling failed", error));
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
function recordScimEmailChange(env: Env, userId: string, email: string, now: string): D1PreparedStatement {
  return env.DB.prepare(`INSERT INTO unconfirmed_email_changes (user_id, email, source, changed_at)
    SELECT ?, ?, 'scim', ? WHERE changes() = 1 ON CONFLICT(user_id) DO UPDATE
    SET email = excluded.email, source = excluded.source, changed_at = excluded.changed_at`).bind(userId, email, now);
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

function audit(context: Context<{ Bindings: Env }>, operation: string, path: string, body: () => Promise<{ response: Response; actorUserId?: string; targetUserId?: string; eventContext?: Record<string, unknown> }>): Promise<Response> {
  return auditStandaloneOperation(context.env, operation, path, body);
}

const SCIM_PATH = "/scim/v2";

inboundScimRoutes.use(`${SCIM_PATH}/*`, async (context, next) => {
  // Disabled or under-configured: the endpoint does not exist, so the
  // integrations console's "off" is what a caller actually sees.
  if (!inboundScimEnabled(context.env)) return context.notFound();
  // RFC 7644 §4: discovery endpoints are unauthenticated.
  if (!new URL(context.req.url).pathname.startsWith(`${SCIM_PATH}/ServiceProviderConfig`)) {
    const denied = await requireScimToken(context);
    if (denied) return denied;
    noteAuditClient("scim-inbound", "SCIM 프로비저닝");
  }
  context.header("Cache-Control", "no-store");
  await next();
  if (context.res.status !== 204) context.res.headers.set("Content-Type", "application/scim+json; charset=utf-8");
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
  const eqMatch = /^(userName|emails(?:\.value)?)\s+eq\s+"([^"]+)"$/i.exec(filter.trim());
  const activeMatch = /^active\s+eq\s+(true|false)$/i.exec(filter.trim());
  if (filter.trim() && !eqMatch && !activeMatch) {
    return Response.json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: "400", scimType: "invalidFilter", detail: "Unsupported filter" }, { status: 400 });
  }
  const startIndex = Math.max(1, Number(url.searchParams.get("startIndex") ?? "1") || 1);
  const count = Math.min(200, Math.max(1, Number(url.searchParams.get("count") ?? "100") || 100));
  const where = eqMatch ? ` WHERE lower(${eqMatch[1]!.toLowerCase() === "username" ? scimUsername : "email"}) = lower(?)` : activeMatch ? " WHERE (banned IS NULL OR banned = 0) = ?" : "";
  const params: (string | number)[] = eqMatch ? [eqMatch[2]!] : activeMatch ? [activeMatch[1]!.toLowerCase() === "true" ? 1 : 0] : [];
  const rows = await context.env.DB.prepare(`SELECT id, name, email, username, role, profile_username_self_assigned AS usernameSelfAssigned,
    (banned IS NULL OR banned = 0) AS active FROM "user"${where} ORDER BY createdAt ASC LIMIT ? OFFSET ?`).bind(...params, count, startIndex - 1).all<ScimUserRow>();
  const total = await context.env.DB.prepare(`SELECT COUNT(*) AS count FROM "user"${where}`).bind(...params).first<{ count: number }>();
  if (eqMatch && (total?.count ?? 0) > 1) return scimError("409", "More than one user matches this identifier");
  return context.json({
    schemas: LIST_SCHEMAS,
    totalResults: total?.count ?? 0,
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
    try {
      await context.env.DB.prepare(
        `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt, username, role)
         VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
      ).bind(id, parsed.name, parsed.email, now, now, parsed.username, "user").run();
    } catch (error) {
      return { response: identifierConflict(error) };
    }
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
    if (isAdministrator(row)) return { response: administratorRefusal() };
    const newEmail = parsed !== null && parsed.email.toLowerCase() !== row.email.toLowerCase() ? parsed.email : null;
    if (newEmail !== null) {
      const clash = await findUserByEmail(context.env, newEmail);
      if (clash) return { response: scimError("409", "A user with this email already exists") };
    }
    const now = new Date().toISOString();
    const clearAlias = newEmail !== null && row.username?.toLowerCase() === row.email.toLowerCase();
    const update = context.env.DB.prepare(`UPDATE "user" SET name = ?, email = ?, updatedAt = ?,
      emailVerified = CASE WHEN ? THEN 0 ELSE emailVerified END,
      username = CASE WHEN ? THEN NULL ELSE username END, "displayUsername" = CASE WHEN ? THEN NULL ELSE "displayUsername" END,
      profile_username_self_assigned = CASE WHEN ? THEN 0 ELSE profile_username_self_assigned END
      WHERE id = ? AND email = ? AND username IS ?`)
      .bind(parsed?.name ?? row.name, parsed?.email ?? row.email, now, Number(newEmail !== null),
        Number(clearAlias), Number(clearAlias), Number(clearAlias), row.id, row.email, row.username);
    try {
      const [written] = await context.env.DB.batch([update, ...(newEmail === null ? [] : [recordScimEmailChange(context.env, row.id, newEmail, now)])]);
      if (!written?.meta.changes) return { response: scimError("409", "The user's sign-in identifiers changed during the update") };
    } catch (error) {
      return { response: identifierConflict(error) };
    }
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
    if (isAdministrator(row)) return { response: administratorRefusal() };
    let active: boolean | null = null;
    let name = row.name;
    let username = row.username;
    let usernameAssigned = false;
    let email = row.email;
    let profileChanged = false;
    let attributesPatch: Record<string, AttributeValue> | null | undefined = undefined;
    for (const operation of body.Operations ?? []) {
      if (operation.op !== "replace" && operation.op !== "Replace" && operation.op !== "remove" && operation.op !== "Remove") continue;
      if (operation.op.toLowerCase() === "replace") {
        const fields: Record<string, unknown> = operation.path == null && operation.value && typeof operation.value === "object" && !Array.isArray(operation.value)
          ? operation.value as Record<string, unknown> : { [String(operation.path)]: operation.value };
        for (const [path, value] of Object.entries(fields)) {
          const key = path.toLowerCase();
          const formatted = key === "name" && value && typeof value === "object" ? (value as { formatted?: unknown }).formatted : value;
          if ((key === "name" || key === "name.formatted" || key === "displayname") && typeof formatted === "string" && formatted.trim()) { name = formatted.trim(); profileChanged = true; }
          if (key === "username" && typeof value === "string" && value.trim()) { username = value.trim(); usernameAssigned = true; profileChanged = true; }
          if (key === "emails" && Array.isArray(value)) {
            const candidate = value.find((entry) => entry && typeof entry.value === "string")?.value;
            if (typeof candidate !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidate.trim())) return { response: scimError("400", "Invalid email") };
            email = candidate.trim(); profileChanged = true;
          }
        }
      }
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
    if (active === null && attributesPatch === undefined && !profileChanged) {
      return { response: scimError("400", "Only active replacement is supported") };
    }
    const now = new Date().toISOString();
    if (profileChanged) {
      const emailChanged = email.toLowerCase() !== row.email.toLowerCase();
      if (emailChanged && await findUserByEmail(context.env, email)) return { response: scimError("409", "A user with this email already exists") };
      if (emailChanged && username?.toLowerCase() === row.email.toLowerCase()) username = null;
      const change = context.env.DB.prepare(`UPDATE "user" SET name = ?, username = ?, email = ?, updatedAt = ?,
        emailVerified = CASE WHEN ? THEN 0 ELSE emailVerified END,
        "displayUsername" = CASE WHEN ? THEN ? ELSE "displayUsername" END,
        profile_username_self_assigned = CASE WHEN ? THEN 0 ELSE profile_username_self_assigned END
        WHERE id = ? AND email = ? AND username IS ?`)
        .bind(name, username, email, now, Number(emailChanged), Number(username !== row.username), username,
          Number(usernameAssigned || username !== row.username), row.id, row.email, row.username);
      try {
        const [written] = await context.env.DB.batch([change, ...(emailChanged ? [recordScimEmailChange(context.env, row.id, email, now)] : [])]);
        if (!written?.meta.changes) return { response: scimError("409", "The user's sign-in identifiers changed during the update") };
      } catch (error) {
        return { response: identifierConflict(error) };
      }
    }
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

const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
type GroupRow = { id: string; name: string };
async function groupResource(env: Env, group: GroupRow) {
  const members = await env.DB.prepare('SELECT m.user_id AS id, u.name FROM directory_group_members m JOIN "user" u ON u.id = m.user_id WHERE m.group_id = ? ORDER BY m.user_id').bind(group.id).all<{ id: string; name: string }>();
  return { schemas: [GROUP_SCHEMA], id: group.id, displayName: group.name, members: members.results.map((member) => ({ value: member.id, display: member.name, type: "User" })), meta: { resourceType: "Group" } };
}
async function getGroup(env: Env, id: string) {
  return env.DB.prepare("SELECT id, name FROM directory_groups WHERE id = ?").bind(id).first<GroupRow>();
}
function memberIds(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length > 500) return null;
  const ids = value.map((member) => member && typeof member === "object" ? (member as { value?: unknown }).value : null);
  return ids.every((id) => typeof id === "string" && id.length > 0 && id.length <= 256) ? [...new Set(ids as string[])] : null;
}
function withdrawGroupMembers(env: Env, groupId: string, userId?: string): D1PreparedStatement[] {
  return ["oauthAccessToken", "oauthRefreshToken", "oauthConsent"].map((table) => env.DB.prepare(
    `DELETE FROM "${table}" WHERE "userId" ${userId ? "= ?" : "IN (SELECT user_id FROM directory_group_members WHERE group_id = ?)"}
     AND "clientId" IN (SELECT substr(subject, 6) FROM app_policy_groups WHERE group_id = ? AND substr(subject, 1, 5) = 'oidc:')`,
  ).bind(userId ?? groupId, groupId));
}

inboundScimRoutes.get(`${SCIM_PATH}/Groups`, async (c) => {
  if (new URL(c.req.url).searchParams.get("filter")?.trim()) return scimError("400", "Unsupported group filter");
  const url = new URL(c.req.url);
  const startIndex = Math.max(1, Number(url.searchParams.get("startIndex")) || 1);
  const count = Math.min(200, Math.max(1, Number(url.searchParams.get("count")) || 100));
  const rows = await c.env.DB.prepare("SELECT id, name FROM directory_groups ORDER BY name LIMIT ? OFFSET ?").bind(count, startIndex - 1).all<GroupRow>();
  const total = await c.env.DB.prepare("SELECT COUNT(*) AS count FROM directory_groups").first<{ count: number }>();
  return c.json({ schemas: LIST_SCHEMAS, totalResults: total?.count ?? 0, startIndex, itemsPerPage: rows.results.length, Resources: await Promise.all(rows.results.map((row) => groupResource(c.env, row))) });
});
inboundScimRoutes.get(`${SCIM_PATH}/Groups/:id`, async (c) => {
  const group = await getGroup(c.env, c.req.param("id"));
  return group ? c.json(await groupResource(c.env, group)) : scimError("404", "Group not found");
});
inboundScimRoutes.post(`${SCIM_PATH}/Groups`, async (c) => {
  const body = await c.req.json().catch(() => null) as { displayName?: unknown; members?: unknown } | null;
  const name = typeof body?.displayName === "string" ? body.displayName.trim() : "";
  const ids = memberIds(body?.members ?? []);
  if (!name || name.length > 128 || !ids) return scimError("400", "Invalid group");
  for (const id of ids) if (!await loadUser(c.env, id)) return scimError("400", "Member not found");
  return audit(c, "scim.inbound.group.create", c.req.path, async () => {
    const id = crypto.randomUUID(); const now = new Date().toISOString();
    try {
      await c.env.DB.batch([
        c.env.DB.prepare("INSERT INTO directory_groups (id, name, description, created_by, created_at, updated_at) VALUES (?, ?, '', 'scim', ?, ?)").bind(id, name, now, now),
        ...ids.map((userId) => c.env.DB.prepare("INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES (?, ?, 'scim', ?)").bind(id, userId, now)),
      ]);
    } catch (error) { if (error instanceof Error && error.message.includes("UNIQUE")) return { response: scimError("409", "Group already exists") }; throw error; }
    return { response: Response.json(await groupResource(c.env, { id, name }), { status: 201 }), targetUserId: id, eventContext: { targetName: name } };
  });
});
inboundScimRoutes.patch(`${SCIM_PATH}/Groups/:id`, async (c) => {
  const group = await getGroup(c.env, c.req.param("id"));
  if (!group) return scimError("404", "Group not found");
  const body = await c.req.json().catch(() => null) as { Operations?: Array<{ op?: unknown; path?: unknown; value?: unknown }> } | null;
  if (!Array.isArray(body?.Operations) || !body.Operations.length) return scimError("400", "Invalid PatchOp");
  const statements: D1PreparedStatement[] = []; const now = new Date().toISOString();
  for (const op of body.Operations) {
    const action = typeof op.op === "string" ? op.op.toLowerCase() : "";
    const path = typeof op.path === "string" ? op.path : "";
    if (path.toLowerCase() === "displayname" && action === "replace" && typeof op.value === "string" && op.value.trim() && op.value.trim().length <= 128) {
      statements.push(c.env.DB.prepare("UPDATE directory_groups SET name = ?, updated_at = ? WHERE id = ?").bind(op.value.trim(), now, group.id));
      continue;
    }
    const filtered = /^members\[value\s+eq\s+"([^"]+)"\]$/i.exec(path);
    if (path.toLowerCase() !== "members" && !filtered) return scimError("400", "Unsupported group patch");
    const ids = filtered ? [filtered[1]!] : memberIds(op.value);
    if (!ids || !["add", "remove", "replace"].includes(action)) return scimError("400", "Invalid members");
    if (action !== "remove") for (const id of ids) if (!await loadUser(c.env, id)) return scimError("400", "Member not found");
    if (action === "replace") statements.push(...withdrawGroupMembers(c.env, group.id), c.env.DB.prepare("DELETE FROM directory_group_members WHERE group_id = ?").bind(group.id));
    for (const id of ids) {
      if (action === "remove") statements.push(...withdrawGroupMembers(c.env, group.id, id), c.env.DB.prepare("DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ?").bind(group.id, id));
      else statements.push(c.env.DB.prepare("INSERT OR IGNORE INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES (?, ?, 'scim', ?)").bind(group.id, id, now));
    }
  }
  return audit(c, "scim.inbound.group.patch", c.req.path, async () => {
    await c.env.DB.batch(statements);
    return { response: Response.json(await groupResource(c.env, (await getGroup(c.env, group.id))!)), targetUserId: group.id };
  });
});
inboundScimRoutes.delete(`${SCIM_PATH}/Groups/:id`, async (c) => {
  const group = await getGroup(c.env, c.req.param("id"));
  if (!group) return scimError("404", "Group not found");
  return audit(c, "scim.inbound.group.delete", c.req.path, async () => {
    await c.env.DB.batch([...withdrawGroupMembers(c.env, group.id), c.env.DB.prepare("DELETE FROM directory_group_members WHERE group_id = ?").bind(group.id), c.env.DB.prepare("DELETE FROM object_attributes WHERE object_type = 'group' AND object_id = ?").bind(group.id), c.env.DB.prepare("DELETE FROM directory_groups WHERE id = ?").bind(group.id)]);
    return { response: new Response(null, { status: 204 }), targetUserId: group.id, eventContext: { targetName: group.name } };
  });
});
inboundScimRoutes.get(`${SCIM_PATH}/Schemas`, (c) => c.json({ schemas: LIST_SCHEMAS, totalResults: 2, startIndex: 1, itemsPerPage: 2, Resources: [{ id: USER_SCHEMAS[0], name: "User", schemas: ["urn:ietf:params:scim:schemas:core:2.0:Schema"], attributes: [] }, { id: GROUP_SCHEMA, name: "Group", schemas: ["urn:ietf:params:scim:schemas:core:2.0:Schema"], attributes: [] }] }));
inboundScimRoutes.get(`${SCIM_PATH}/ResourceTypes`, (c) => c.json({ schemas: LIST_SCHEMAS, totalResults: 2, startIndex: 1, itemsPerPage: 2, Resources: [{ schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: USER_SCHEMAS[0] }, { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "Group", name: "Group", endpoint: "/Groups", schema: GROUP_SCHEMA }] }));
