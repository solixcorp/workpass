import { Hono, type Context } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import { claimNamespace } from "../claims/protocol-claims";
import { sealString, unsealString } from "../crypto/sealed";
import { assertOutboundHttpsUrl } from "../delivery/outbound";
import type { Env } from "../env";
import { MAX_NOTIFICATION_DEPTH, NOTIFICATION_DEPTH_KEY } from "../policies/event-depth";
import { requireAdministrator } from "../security/authorization";

const HOOK_TYPES = ["token.pre_issue", "saml.pre_issue", "registration.pre_create"] as const;
export type InlineHookType = (typeof HOOK_TYPES)[number];
type FailMode = "fail_open" | "fail_closed";
type ClaimValue = string | number | boolean | string[];
type HookStatus = "succeeded" | "denied" | "failed";

type InlineHookRow = {
  id: string;
  slug: string;
  name: string;
  hook_type: InlineHookType;
  endpoint_url: string;
  secret_encrypted: string;
  timeout_ms: number;
  fail_mode: FailMode;
  enabled: number;
  last_invoked_at: string | null;
  last_status: HookStatus | null;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export interface InlineHookResult {
  allowed: boolean;
  denyReason?: string;
  addedClaims: Record<string, ClaimValue>;
  addedSamlAttributes: Array<{ name: string; value: string }>;
}

const RESERVED_CLAIMS = new Set([
  "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "nonce", "azp", "at_hash", "c_hash",
  "cnf", "act", "scope", "scp", "client_id", "role", "roles", "entitlements", "email", "email_verified",
  "auth_time", "acr", "amr", "s_hash", "may_act", "groups", "permissions", "__proto__", "constructor", "prototype",
]);
const encoder = new TextEncoder();
const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const RESPONSE_BYTE_LIMIT = 65_536;

function secretContext(slug: string): string {
  return `workpass:inline-hook:${slug}`;
}

async function fallbackKey(env: Env, slug: string): Promise<CryptoKey> {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is required for inline hook secret storage");
  const root = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(secretContext(slug)) },
    root, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

function encodeBase64(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

async function encryptSecret(env: Env, slug: string, secret: string): Promise<string> {
  if (env.AEAD_SEALING_KEY) return sealString(env, secret, secretContext(slug));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await fallbackKey(env, slug), encoder.encode(secret));
  return `hkdf-v1.${encodeBase64(iv)}.${encodeBase64(new Uint8Array(sealed))}`;
}

async function readSecret(env: Env, hook: InlineHookRow): Promise<string> {
  const envelope = hook.secret_encrypted;
  if (!envelope.startsWith("hkdf-v1.")) return unsealString(env, envelope, secretContext(hook.slug));
  const [, nonce, ciphertext, extra] = envelope.split(".");
  if (!nonce || !ciphertext || extra !== undefined) throw new Error("Invalid inline hook secret envelope");
  const iv = decodeBase64(nonce);
  if (iv.length !== 12) throw new Error("Invalid inline hook secret nonce");
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await fallbackKey(env, hook.slug), decodeBase64(ciphertext));
  return new TextDecoder().decode(opened);
}

export async function hmacSha256(secret: string | ArrayBuffer, data: string): Promise<ArrayBuffer> {
  const key = await crypto.subtle.importKey(
    "raw", typeof secret === "string" ? encoder.encode(secret) : secret,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  return crypto.subtle.sign("HMAC", key, encoder.encode(data));
}

export async function signedHookHeaders(secret: string | ArrayBuffer, rawBody: string, prefix: "Hook" | "Workflow") {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = Array.from(new Uint8Array(await hmacSha256(secret, `${timestamp}.${rawBody}`)),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
  return {
    "Content-Type": "application/json",
    [`X-WorkPass-${prefix}-Timestamp`]: timestamp,
    [`X-WorkPass-${prefix}-Signature`]: `sha256=${signature}`,
  };
}

export function hookDestination(raw: string): URL {
  const url = assertOutboundHttpsUrl(raw, "The endpoint URL");
  if (url.username || url.password || url.hash) throw new Error("The endpoint URL cannot contain credentials or a fragment");
  return url;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isClaimValue(value: unknown): value is ClaimValue {
  return typeof value === "string" || typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value)) ||
    (Array.isArray(value) && value.every((entry) => typeof entry === "string"));
}

function samlText(value: string): string {
  // Strip control characters and code points that signed XML cannot preserve.
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u2028\uD800-\uDFFF\uFFFE\uFFFF]/gu, "");
}

function emptyResult(): InlineHookResult {
  return { allowed: true, addedClaims: {}, addedSamlAttributes: [] };
}

function deny(denyReason: string): InlineHookResult {
  return { ...emptyResult(), allowed: false, denyReason };
}

function parseCommands(env: Env, response: unknown): InlineHookResult {
  if (!isRecord(response)) throw new Error("Invalid inline hook response");
  const result = emptyResult();
  if (response.commands === undefined) return result;
  if (!Array.isArray(response.commands)) throw new Error("Invalid inline hook commands");
  const namespace = `${claimNamespace(env)}/`;
  for (const command of response.commands) {
    if (!isRecord(command) || typeof command.type !== "string") throw new Error("Invalid inline hook command");
    const value = command.value;
    if (command.type === "com.workpass.action.deny") {
      const reason = isRecord(value) ? value.reason : value;
      return deny((typeof reason === "string" && samlText(reason).trim().slice(0, 256)) || "inline_hook_denied");
    }
    if (command.type === "com.workpass.tokens.claim.add" && isRecord(value)) {
      for (const [name, claim] of Object.entries(value)) {
        if (/^\S{1,256}$/u.test(name) && samlText(name) === name && !RESERVED_CLAIMS.has(name.toLowerCase()) &&
            !name.startsWith(namespace) && isClaimValue(claim)) result.addedClaims[name] = claim;
      }
    }
    if (command.type === "com.workpass.saml.attribute.add" && isRecord(value) &&
        typeof value.name === "string" && typeof value.value === "string") {
      const name = samlText(value.name).trim();
      if (name && name.toLowerCase() !== "entitlements" && !name.startsWith(namespace)) {
        result.addedSamlAttributes.push({ name, value: samlText(value.value) });
      }
    }
  }
  return result;
}

async function readHookResponse(response: Response): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing inline hook response body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) return JSON.parse(text + decoder.decode());
      bytes += chunk.value.byteLength;
      if (bytes > RESPONSE_BYTE_LIMIT) throw new Error("Inline hook response is too large");
      text += decoder.decode(chunk.value, { stream: true });
    }
  } finally {
    void reader.cancel().catch(() => undefined);
  }
}

async function invokeHook(env: Env, hook: InlineHookRow, rawBody: string) {
  const invokedAt = new Date().toISOString();
  let status: HookStatus = "failed";
  let result: InlineHookResult;
  try {
    const endpoint = hookDestination(hook.endpoint_url);
    const headers = await signedHookHeaders(await readSecret(env, hook), rawBody, "Hook");
    const response = await fetch(endpoint.href, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(hook.timeout_ms), headers, body: rawBody,
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      throw new Error("Inline hook returned an unsuccessful status");
    }
    result = parseCommands(env, await readHookResponse(response));
    status = result.allowed ? "succeeded" : "denied";
  } catch {
    result = hook.fail_mode === "fail_closed" ? deny("inline_hook_failed") : emptyResult();
  }
  await env.DB.prepare(`UPDATE inline_hooks SET last_invoked_at = ?, last_status = ?
    WHERE id = ? AND (last_invoked_at IS NULL OR last_invoked_at <= ?)`)
    .bind(invokedAt, status, hook.id, invokedAt).run().catch(() => undefined);
  return { ...result, status };
}

export async function executeInlineHooks(
  env: Env, hookType: InlineHookType, contextPayload: Record<string, unknown>,
): Promise<InlineHookResult> {
  const { results: hooks } = await env.DB.prepare(`SELECT * FROM inline_hooks
    WHERE hook_type = ? AND enabled = 1 ORDER BY created_at, id`).bind(hookType).all<InlineHookRow>();
  const result = emptyResult();
  if (hooks.length === 0) return result;
  const rawBody = JSON.stringify(contextPayload);
  for (const hook of hooks) {
    const invocation = await invokeHook(env, hook, rawBody);
    if (!invocation.allowed) return deny(invocation.denyReason ?? "inline_hook_denied");
    Object.assign(result.addedClaims, invocation.addedClaims);
    result.addedSamlAttributes.push(...invocation.addedSamlAttributes);
  }
  return result;
}

type AdminContext = { Bindings: Env; Variables: { actorId: string } };
export const inlineHooksAdminRoutes = new Hono<AdminContext>();

inlineHooksAdminRoutes.use("/inline-hooks/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  const actor = await requireAdministrator(context as unknown as Context<{ Bindings: Env }>);
  if (actor instanceof Response) return actor;
  context.set("actorId", actor.userId);
  await next();
});

const PUBLIC_COLUMNS = `id, slug, name, hook_type, endpoint_url, timeout_ms, fail_mode, enabled,
  last_invoked_at, last_status, created_by, created_at, updated_at`;

inlineHooksAdminRoutes.get("/inline-hooks", async (context) => {
  const { results: hooks } = await context.env.DB.prepare(`SELECT ${PUBLIC_COLUMNS} FROM inline_hooks ORDER BY created_at DESC, id`).all();
  return context.json({ hooks });
});

function hookDraft(raw: unknown, creating: boolean) {
  if (!isRecord(raw)) throw new Error("Expected an inline hook object");
  const { slug, name, hookType, endpointUrl, secret, timeoutMs, failMode } = raw;
  if (creating && (typeof slug !== "string" || !SLUG.test(slug))) throw new Error("Invalid hook slug");
  if (typeof name !== "string" || !name.trim() || name.trim().length > 128) throw new Error("Invalid hook name");
  if (!HOOK_TYPES.includes(hookType as InlineHookType)) throw new Error("Invalid hook type");
  if (typeof endpointUrl !== "string" || endpointUrl.length > 2048) throw new Error("Invalid endpoint URL");
  if ((creating || secret !== undefined) && (typeof secret !== "string" || !secret.trim() || secret.length > 1024)) {
    throw new Error("A signing secret of 1–1024 characters is required");
  }
  if (timeoutMs !== undefined && (typeof timeoutMs !== "number" || !Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 5000)) {
    throw new Error("Timeout must be an integer between 500 and 5000 ms");
  }
  if (failMode !== undefined && failMode !== "fail_open" && failMode !== "fail_closed") throw new Error("Invalid failure mode");
  return {
    slug: slug as string, name: name.trim(), hookType: hookType as InlineHookType, endpoint: hookDestination(endpointUrl).href,
    secret: secret as string | undefined, timeoutMs: timeoutMs as number | undefined, failMode,
  };
}

async function saveHook(context: Context<AdminContext>, existingSlug?: string) {
  let draft: ReturnType<typeof hookDraft>;
  try {
    draft = hookDraft(await context.req.json(), existingSlug === undefined);
  } catch (error) {
    return context.json({ error: error instanceof SyntaxError ? "Invalid JSON" : (error as Error).message }, 400);
  }
  const env = context.env;
  const actorUserId = context.get("actorId");
  const slug = existingSlug ?? draft.slug;
  return auditStandaloneOperation(env, `inline_hook.${existingSlug ? "update" : "create"}`, context.req.path, async () => {
    const secret = draft.secret === undefined ? null : await encryptSecret(env, slug, draft.secret);
    const now = new Date().toISOString();
    const statement = existingSlug === undefined
      ? env.DB.prepare(`INSERT INTO inline_hooks (id, slug, name, hook_type, endpoint_url, secret_encrypted,
          timeout_ms, fail_mode, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT (slug) DO NOTHING RETURNING ${PUBLIC_COLUMNS}`)
        .bind(crypto.randomUUID(), slug, draft.name, draft.hookType, draft.endpoint, secret,
          draft.timeoutMs ?? 2500, draft.failMode ?? "fail_closed", actorUserId, now, now)
      : env.DB.prepare(`UPDATE inline_hooks SET name = ?, hook_type = ?, endpoint_url = ?,
          secret_encrypted = COALESCE(?, secret_encrypted), timeout_ms = COALESCE(?, timeout_ms),
          fail_mode = COALESCE(?, fail_mode), updated_at = ? WHERE slug = ? RETURNING ${PUBLIC_COLUMNS}`)
        .bind(draft.name, draft.hookType, draft.endpoint, secret, draft.timeoutMs ?? null, draft.failMode ?? null, now, slug);
    const hook = await statement.first();
    const response = hook
      ? context.json({ hook }, existingSlug === undefined ? 201 : 200)
      : existingSlug === undefined ? context.json({ error: "Hook slug already exists" }, 409)
        : context.json({ error: "Inline hook not found" }, 404);
    return { response, actorUserId };
  }, { slug, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
}

inlineHooksAdminRoutes.post("/inline-hooks", (context) => saveHook(context));
inlineHooksAdminRoutes.put("/inline-hooks/:slug", (context) => saveHook(context, context.req.param("slug")));

for (const action of ["enable", "disable"] as const) {
  inlineHooksAdminRoutes.post(`/inline-hooks/:slug/${action}`, async (context) => {
    const slug = context.req.param("slug");
    return auditStandaloneOperation(context.env, `inline_hook.${action}`, context.req.path, async () => {
      const hook = await context.env.DB.prepare(`UPDATE inline_hooks SET enabled = ?, updated_at = ?
        WHERE slug = ? RETURNING ${PUBLIC_COLUMNS}`)
        .bind(action === "enable" ? 1 : 0, new Date().toISOString(), slug).first();
      return {
        response: hook ? context.json({ hook }) : context.json({ error: "Inline hook not found" }, 404),
        actorUserId: context.get("actorId"),
      };
    }, { slug, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
  });
}

inlineHooksAdminRoutes.delete("/inline-hooks/:slug", async (context) => {
  const slug = context.req.param("slug");
  return auditStandaloneOperation(context.env, "inline_hook.delete", context.req.path, async () => {
    const env = context.env;
    const deleted = await env.DB.prepare("DELETE FROM inline_hooks WHERE slug = ? AND enabled = 0 RETURNING id").bind(slug).first();
    const existing = deleted ? null : await env.DB.prepare("SELECT id FROM inline_hooks WHERE slug = ?").bind(slug).first();
    return {
      response: deleted ? context.json({ deleted: true })
        : existing ? context.json({ error: "Disable the inline hook before deleting it" }, 409)
          : context.json({ error: "Inline hook not found" }, 404),
      actorUserId: context.get("actorId"),
    };
  }, { slug, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
});

inlineHooksAdminRoutes.post("/inline-hooks/:slug/test", async (context) => {
  const slug = context.req.param("slug");
  return auditStandaloneOperation(context.env, "inline_hook.test", context.req.path, async () => {
    const env = context.env;
    const actorUserId = context.get("actorId");
    const hook = await env.DB.prepare("SELECT * FROM inline_hooks WHERE slug = ?").bind(slug).first<InlineHookRow>();
    if (!hook) return { response: context.json({ error: "Inline hook not found" }, 404), actorUserId };
    const sample = { test: true, hookType: hook.hook_type, userId: "sample-user", email: "sample@example.com", clientId: "sample-client" };
    const result = await invokeHook(env, hook, JSON.stringify(sample));
    return { response: context.json(result), actorUserId, eventContext: { hook_status: result.status } };
  }, { slug, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
});
