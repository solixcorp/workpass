import { Hono } from "hono";
import type { Context } from "hono";
import { createAuth } from "../auth/config";
import { evaluateAppAccess, loadAppAccessPolicy } from "../access/policies";
import { auditStandaloneOperation } from "../audit/store";
import { disclose } from "../applications/disclosures";
import { recordAppActivity } from "../applications/activity-store";
import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { requireAdministrator, requireSameOrigin } from "../security/authorization";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { userIsActive } from "../security/issuance-guard";
import { consumeSwaGrant, getEnabledSwaApplicationByOrigin, getSwaApplication } from "./applications";

const DEFAULT_USERNAME_SELECTOR = 'input[type="email"], input[name="username"], input[type="text"]';
const DEFAULT_PASSWORD_SELECTOR = 'input[type="password"]';
const DEFAULT_SUBMIT_SELECTOR = 'button[type="submit"], input[type="submit"]';
const REJECTION = "The request cannot be processed";

type VaultRow = {
  id: string;
  swa_app_id: string;
  scope: "shared" | "user";
  owner_user_id: string;
  username: string;
  sealed_password: string;
  username_selector: string;
  password_selector: string;
  submit_selector: string;
  allow_user_override: number;
  updated_by: string;
  updated_at: string;
};

export async function ensureSwaVaultSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS swa_vault_credentials (
    id TEXT PRIMARY KEY,
    swa_app_id TEXT NOT NULL REFERENCES swa_applications(id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('shared','user')),
    owner_user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL,
    sealed_password TEXT NOT NULL,
    username_selector TEXT NOT NULL DEFAULT 'input[type="email"], input[name="username"], input[type="text"]',
    password_selector TEXT NOT NULL DEFAULT 'input[type="password"]',
    submit_selector TEXT NOT NULL DEFAULT 'button[type="submit"], input[type="submit"]',
    allow_user_override INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (swa_app_id, scope, owner_user_id)
  )`).run();
}

function aad(app: { id: string; origin: string }, scope: "shared" | "user", ownerUserId: string): string {
  return `swa-vault:v1:${app.id}:${app.origin}:${scope}:${ownerUserId}`;
}

function validSelector(value: unknown, fallback: string): string | null {
  if (value === undefined) return fallback;
  if (typeof value !== "string" || !value.trim() || value.length > 512) return null;
  return value.trim();
}

async function readBody(context: Context): Promise<Record<string, unknown> | null> {
  try {
    const value: unknown = await context.req.json();
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch { return null; }
}

async function sharedRow(env: Env, appId: string): Promise<VaultRow | null> {
  return env.DB.prepare("SELECT * FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'shared' AND owner_user_id = ''")
    .bind(appId).first<VaultRow>();
}

function responseView(row: VaultRow | null) {
  return {
    configured: Boolean(row),
    username: row?.username ?? "",
    hasPassword: Boolean(row?.sealed_password),
    usernameSelector: row?.username_selector ?? DEFAULT_USERNAME_SELECTOR,
    passwordSelector: row?.password_selector ?? DEFAULT_PASSWORD_SELECTOR,
    submitSelector: row?.submit_selector ?? DEFAULT_SUBMIT_SELECTOR,
    allowUserOverride: row ? row.allow_user_override === 1 : true,
    updatedAt: row?.updated_at ?? null,
  };
}

async function writeCredential(env: Env, app: { id: string; origin: string }, scope: "shared" | "user", ownerUserId: string, actorId: string, body: Record<string, unknown>, previous: VaultRow | null): Promise<Response> {
  if (typeof body.username !== "string" || !body.username.trim() || body.username.length > 512) return Response.json({ error: "Invalid username" }, { status: 400 });
  if (body.password !== undefined && (typeof body.password !== "string" || body.password.length === 0 || body.password.length > 4096)) return Response.json({ error: "Invalid password" }, { status: 400 });
  const usernameSelector = validSelector(body.usernameSelector, previous?.username_selector ?? DEFAULT_USERNAME_SELECTOR);
  const passwordSelector = validSelector(body.passwordSelector, previous?.password_selector ?? DEFAULT_PASSWORD_SELECTOR);
  const submitSelector = validSelector(body.submitSelector, previous?.submit_selector ?? DEFAULT_SUBMIT_SELECTOR);
  if (!usernameSelector || !passwordSelector || !submitSelector) return Response.json({ error: "Invalid selector" }, { status: 400 });
  if (scope === "shared" && body.allowUserOverride !== undefined && typeof body.allowUserOverride !== "boolean") return Response.json({ error: "Invalid allowUserOverride" }, { status: 400 });
  if (!previous && typeof body.password !== "string") return Response.json({ error: "Password is required" }, { status: 400 });
  let sealedPassword = previous?.sealed_password ?? "";
  if (typeof body.password === "string") {
    try { sealedPassword = await sealString(env, body.password, aad(app, scope, ownerUserId)); }
    catch { return Response.json({ error: "Credential sealing is unavailable" }, { status: 409 }); }
  }
  const now = new Date().toISOString();
  await env.DB.prepare(`INSERT INTO swa_vault_credentials
      (id, swa_app_id, scope, owner_user_id, username, sealed_password, username_selector, password_selector, submit_selector, allow_user_override, updated_by, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (swa_app_id, scope, owner_user_id) DO UPDATE SET username = excluded.username,
      sealed_password = excluded.sealed_password, username_selector = excluded.username_selector,
      password_selector = excluded.password_selector, submit_selector = excluded.submit_selector,
      allow_user_override = excluded.allow_user_override, updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
    .bind(previous?.id ?? crypto.randomUUID(), app.id, scope, ownerUserId, body.username.trim(), sealedPassword,
      usernameSelector, passwordSelector, submitSelector,
      scope === "shared" ? (body.allowUserOverride === undefined ? previous?.allow_user_override ?? 1 : body.allowUserOverride ? 1 : 0) : 1,
      actorId, now).run();
  return Response.json({ saved: true, updatedAt: now });
}

export const swaVaultAdminRoutes = new Hono<{ Bindings: Env }>();

swaVaultAdminRoutes.get("/swa-applications/:id/vault", async (c) => {
  const actor = await requireAdministrator(c);
  if (actor instanceof Response) return actor;
  await ensureSwaVaultSchema(c.env);
  const app = await getSwaApplication(c.env, c.req.param("id"));
  if (!app) return c.json({ error: "Application not found" }, 404);
  return c.json(responseView(await sharedRow(c.env, app.id)));
});

swaVaultAdminRoutes.put("/swa-applications/:id/vault", async (c) => {
  const actor = await requireAdministrator(c);
  if (actor instanceof Response) return actor;
  await ensureSwaVaultSchema(c.env);
  const app = await getSwaApplication(c.env, c.req.param("id"));
  if (!app) return c.json({ error: "Application not found" }, 404);
  const body = await readBody(c);
  if (!body) return c.json({ error: "Invalid body" }, 400);
  return auditStandaloneOperation(c.env, "swa.vault.admin_upsert", c.req.path, async () => ({
    response: await writeCredential(c.env, app, "shared", "", actor.userId, body, await sharedRow(c.env, app.id)),
    actorUserId: actor.userId,
    targetUserId: app.id,
  }));
});

swaVaultAdminRoutes.delete("/swa-applications/:id/vault", async (c) => {
  const actor = await requireAdministrator(c);
  if (actor instanceof Response) return actor;
  const app = await getSwaApplication(c.env, c.req.param("id"));
  if (!app) return c.json({ error: "Application not found" }, 404);
  return auditStandaloneOperation(c.env, "swa.vault.admin_delete", c.req.path, async () => {
    await c.env.DB.prepare("DELETE FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'shared' AND owner_user_id = ''").bind(app.id).run();
    return { response: Response.json({ deleted: true }), actorUserId: actor.userId, targetUserId: app.id };
  });
});

export const swaVaultUserRoutes = new Hono<{ Bindings: Env }>();

async function getActiveSession(c: Context<{ Bindings: Env }>) {
  const session = await createAuth(c.env).api.getSession({ headers: c.req.raw.headers });
  if (!session || !(await userIsActive(c.env, session.user.id).catch(() => false))) return { response: Response.json({ error: REJECTION }, { status: 401 }) };
  const geo = await enforceAuthenticatedSessionGeoBinding(c.env, c.req.raw, session);
  if (geo) return { response: geo };
  return { session };
}

async function userApp(c: Context<{ Bindings: Env }>, session: { user: { id: string } }) {
  const app = await getSwaApplication(c.env, c.req.param("appId"));
  if (!app?.enabled) return { response: Response.json({ error: REJECTION }, { status: 404 }) };
  await ensureSwaVaultSchema(c.env);
  const shared = await sharedRow(c.env, app.id);
  if (shared?.allow_user_override === 0) return { response: Response.json({ error: REJECTION }, { status: 403 }) };
  return { app, shared, session };
}

swaVaultUserRoutes.get("/api/swa/vault/:appId", async (c) => {
  const auth = await getActiveSession(c);
  if ("response" in auth) return auth.response;
  const found = await userApp(c, auth.session);
  if ("response" in found) return found.response;
  const row = await c.env.DB.prepare("SELECT * FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'user' AND owner_user_id = ?")
    .bind(found.app.id, auth.session.user.id).first<VaultRow>();
  return c.json(responseView(row));
});

swaVaultUserRoutes.put("/api/swa/vault/:appId", async (c) => {
  const originFailure = requireSameOrigin(c);
  if (originFailure) return originFailure;
  const auth = await getActiveSession(c);
  if ("response" in auth) return auth.response;
  const found = await userApp(c, auth.session);
  if ("response" in found) return found.response;
  const body = await readBody(c);
  if (!body) return c.json({ error: "Invalid body" }, 400);
  const previous = await c.env.DB.prepare("SELECT * FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'user' AND owner_user_id = ?")
    .bind(found.app.id, auth.session.user.id).first<VaultRow>();
  return writeCredential(c.env, found.app, "user", auth.session.user.id, auth.session.user.id, body, previous);
});

swaVaultUserRoutes.delete("/api/swa/vault/:appId", async (c) => {
  const originFailure = requireSameOrigin(c);
  if (originFailure) return originFailure;
  const auth = await getActiveSession(c);
  if ("response" in auth) return auth.response;
  const found = await userApp(c, auth.session);
  if ("response" in found) return found.response;
  await c.env.DB.prepare("DELETE FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'user' AND owner_user_id = ?")
    .bind(found.app.id, auth.session.user.id).run();
  return c.json({ deleted: true });
});

function cors(c: Context, origin: string) {
  c.header("Access-Control-Allow-Origin", origin);
  c.header("Vary", "Origin");
  c.header("Cache-Control", "no-store");
}

swaVaultUserRoutes.options("/api/swa/autofill", async (c) => {
  const origin = c.req.header("origin") ?? "";
  if (!await getEnabledSwaApplicationByOrigin(c.env, origin)) return c.json({ error: REJECTION }, 403);
  cors(c, origin);
  c.header("Access-Control-Allow-Methods", "POST, OPTIONS");
  c.header("Access-Control-Allow-Headers", "Content-Type");
  c.header("Access-Control-Max-Age", "300");
  return c.body(null, 204);
});

swaVaultUserRoutes.post("/api/swa/autofill", async (c) => {
  const origin = c.req.header("origin") ?? "";
  const app = await getEnabledSwaApplicationByOrigin(c.env, origin);
  if (!app) return c.json({ error: REJECTION }, 403);
  cors(c, origin);
  let body: unknown;
  try { body = await c.req.json(); } catch { return c.json({ error: REJECTION }, 400); }
  const grantToken = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>).grantToken : null;
  if (typeof grantToken !== "string" || !grantToken || grantToken.length > 128) return c.json({ error: REJECTION }, 401);
  const grant = await consumeSwaGrant(c.env, grantToken);
  if (!grant || grant.applicationId !== app.id) return c.json({ error: REJECTION }, 401);
  if (!(await userIsActive(c.env, grant.userId).catch(() => false))) return c.json({ error: REJECTION }, 401);
  const boundApplication = await c.env.DB.prepare(
    "SELECT id FROM applications WHERE protocol = 'swa' AND binding = ? AND enabled = 1 LIMIT 1",
  ).bind(app.origin).first<{ id: string }>();
  if (!boundApplication) return c.json({ error: REJECTION }, 403);
  const policy = await loadAppAccessPolicy(c.env, `swa:${app.origin}`);
  if (policy && !(await evaluateAppAccess(c.env, policy, grant.userId)).allowed) return c.json({ error: REJECTION }, 403);
  await ensureSwaVaultSchema(c.env);
  const personal = await c.env.DB.prepare("SELECT * FROM swa_vault_credentials WHERE swa_app_id = ? AND scope = 'user' AND owner_user_id = ?")
    .bind(app.id, grant.userId).first<VaultRow>();
  const shared = personal ? null : await sharedRow(c.env, app.id);
  const credential = personal ?? shared;
  if (!credential) return c.json({ error: REJECTION }, 404);
  let password: string;
  try { password = await unsealString(c.env, credential.sealed_password, aad(app, credential.scope, credential.owner_user_id)); }
  catch { return c.json({ error: REJECTION }, 503); }
  const response = await auditStandaloneOperation(c.env, "swa.vault.autofill", c.req.path, async () => ({
    response: Response.json({ origin: app.origin, username: credential.username, password, selectors: {
      username: credential.username_selector, password: credential.password_selector, submit: credential.submit_selector,
    } }),
    actorUserId: grant.userId,
    targetUserId: app.id,
  }));
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", origin);
  headers.set("Vary", "Origin");
  headers.set("Cache-Control", "no-store");
  if (response.ok) {
    const subject = `swa:${app.origin}`;
    disclose(c.env, subject, grant.userId, "swa", { autofill: credential.scope === "shared" ? "공용 로그인 정보" : "개인 로그인 정보" });
    recordAppActivity(c.env, { subject, userId: grant.userId, kind: "autofill", method: "swa" });
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
});
