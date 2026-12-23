/**
 * better-auth server hooks bridging the policy framework onto the password
 * endpoints better-auth owns directly (change-password, admin/set-user-password,
 * reset-password) and the password login endpoints (sign-in/email,
 * sign-in/username). Defined inside createAuth so each hook closes over the
 * request-time env.
 *
 * Contract notes (better-auth dispatch):
 * - `before` handlers may return undefined (no modification) or throw an
 *   APIError to reject the request.
 * - `after` handlers MUST return an object; the dispatcher reads
 *   `result.headers` (guarded) and `result.response !== undefined` decides
 *   short-circuiting, so we return an inert `{ headers: undefined,
 *   response: undefined }` when we only recorded side effects.
 */

import { APIError } from "better-auth/api";
import type { Env } from "../env";
import {
  enforcePasswordEntry,
  evaluateLoginSurface,
  geoFromRequest,
  policyClientIp,
  recordSuccessfulPasswordWrite,
} from "./password-entry";
import { recordReputationOutcome } from "./reputation";

interface HookAuthContext {
  secret?: unknown;
  authCookies?: { sessionToken?: { name?: unknown } };
  internalAdapter?: {
    findSession?: (token: string) => Promise<{
      session?: { userId?: unknown; expiresAt?: unknown } | null;
      user?: { id?: unknown; role?: unknown } | null;
    } | null>;
    findVerificationValue?: (identifier: string) => Promise<{ value?: unknown; expiresAt?: unknown } | null>;
  };
}

interface HookPayload {
  path: string;
  body: Record<string, unknown> | null;
  headers: Headers | undefined;
  session?: { user?: { id?: string; role?: string | null } | null } | null;
  request?: Request;
  returned?: unknown;
  auth: HookAuthContext | null;
}

function readContext(hookContext: unknown): HookPayload {
  const value = (hookContext ?? {}) as {
    path?: string;
    body?: Record<string, unknown> | null;
    headers?: Headers;
    session?: { user?: { id?: string; role?: string | null } | null } | null;
    request?: Request;
    returned?: unknown;
    context?: (HookAuthContext & {
      session?: { user?: { id?: string; role?: string | null } | null } | null;
      request?: Request;
      returned?: unknown;
    }) | null;
  };
  return {
    path: value.path ?? "",
    body: value.body ?? null,
    headers: value.headers,
    // Only better-auth's own session middleware fills this; a caller cannot.
    session: value.context?.session ?? value.session,
    request: value.context?.request ?? value.request,
    returned: value.context?.returned ?? value.returned,
    auth: value.context ?? null,
  };
}

function pickPassword(body: Record<string, unknown> | null | undefined): string | null {
  if (!body) return null;
  for (const candidate of [body.newPassword, body.new_password, body.password]) {
    if (typeof candidate === "string" && candidate.length > 0) return candidate;
  }
  return null;
}

/**
 * Whether the endpoint actually did its work. better-auth hands after-hooks
 * the endpoint's return value: an APIError (an Error carrying `statusCode`)
 * on failure, the JSON body on success. A body may itself carry a `status`
 * field (reset-password answers `{ status: true }`), so `status` is never
 * read as an HTTP code.
 */
export function endpointSucceeded(returned: unknown): boolean {
  if (returned === undefined || returned === null) return false;
  if (returned instanceof Response) return returned.ok;
  if (returned instanceof Error) return false;
  if (typeof returned === "object") {
    const statusCode = (returned as { statusCode?: unknown }).statusCode;
    if (typeof statusCode === "number") return statusCode < 400;
  }
  return true;
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** The session token from better-auth's signed cookie, when the signature verifies. */
async function signedSessionToken(headers: Headers | undefined, auth: HookAuthContext | null): Promise<string | null> {
  const name = auth?.authCookies?.sessionToken?.name;
  const secret = auth?.secret;
  const header = headers?.get("cookie");
  if (typeof name !== "string" || typeof secret !== "string" || !header) return null;
  let raw: string | null = null;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index > 0 && part.slice(0, index).trim() === name) raw = part.slice(index + 1).trim();
  }
  if (!raw) return null;
  let decoded: string;
  try { decoded = decodeURIComponent(raw); } catch { return null; }
  const dot = decoded.lastIndexOf(".");
  if (dot <= 0) return null;
  const token = decoded.slice(0, dot);
  const signature = decoded.slice(dot + 1);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = base64(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(token))));
  if (expected.length !== signature.length) return null;
  let difference = 0;
  for (let index = 0; index < expected.length; index += 1) difference |= expected.charCodeAt(index) ^ signature.charCodeAt(index);
  return difference === 0 ? token : null;
}

/**
 * The signed-in actor. Before-hooks run ahead of the endpoint's own session
 * middleware, so the cookie is verified and resolved here; a body field is
 * never an identity.
 */
async function actingUser(payload: HookPayload): Promise<{ id: string; admin: boolean } | null> {
  const fromMiddleware = payload.session?.user;
  if (fromMiddleware && typeof fromMiddleware.id === "string" && fromMiddleware.id) {
    return { id: fromMiddleware.id, admin: hasAdminRole(fromMiddleware.role) };
  }
  try {
    const token = await signedSessionToken(payload.headers, payload.auth);
    const findSession = payload.auth?.internalAdapter?.findSession;
    if (!token || !findSession) return null;
    const found = await findSession(token);
    const expiresAt = found?.session?.expiresAt;
    const expiry = expiresAt instanceof Date ? expiresAt.getTime() : typeof expiresAt === "string" || typeof expiresAt === "number" ? new Date(expiresAt).getTime() : NaN;
    if (!found?.user || typeof found.user.id !== "string" || !(expiry > Date.now())) return null;
    return { id: found.user.id, admin: hasAdminRole(found.user.role) };
  } catch {
    return null;
  }
}

function hasAdminRole(role: unknown): boolean {
  return typeof role === "string" && role.split(",").map((entry) => entry.trim()).includes("admin");
}

/** The user a reset token was issued to, while the token is still live. */
async function resetTokenUser(payload: HookPayload): Promise<string | null> {
  const token = payload.body?.token;
  const find = payload.auth?.internalAdapter?.findVerificationValue;
  if (typeof token !== "string" || !token || token.length > 512 || !find) return null;
  try {
    const verification = await find(`reset-password:${token}`);
    const expiresAt = verification?.expiresAt;
    const expiry = expiresAt instanceof Date ? expiresAt.getTime() : typeof expiresAt === "string" || typeof expiresAt === "number" ? new Date(expiresAt).getTime() : NaN;
    if (!verification || typeof verification.value !== "string" || !(expiry > Date.now())) return null;
    return verification.value;
  } catch {
    return null;
  }
}

/**
 * The account a password write targets, derived from proof the endpoint
 * itself trusts: the verified session for self-service writes, the reset
 * token for resets, and `body.userId` only when the actor is an administrator
 * on the admin surface. Anything else yields null and the hook stays out.
 */
async function passwordWriteTarget(path: string, payload: HookPayload): Promise<string | null> {
  if (path === "/reset-password") return await resetTokenUser(payload);
  const actor = await actingUser(payload);
  if (!actor) return null;
  if (path === "/admin/set-user-password") {
    const target = payload.body?.userId;
    return actor.admin && typeof target === "string" && target ? target : null;
  }
  return actor.id;
}

function reject(messages: string[]): never {
  throw new APIError("FORBIDDEN", { message: messages.join("; ") });
}

/** Password write paths better-auth serves directly. */
const PASSWORD_ENTRY_PATHS = new Set(["/change-password", "/set-password", "/admin/set-user-password", "/reset-password", "/admin/create-user", "/sign-up/email"]);
/**
 * Plaintext login paths. Passkey and OPAQUE sign-ins run the login surface
 * and reputation accounting in their own session-issuing gates
 * (src/security/risk-auth-middleware.ts, src/auth/opaque-login.ts).
 */
const PASSWORD_LOGIN_PATHS = new Set(["/sign-in/email", "/sign-in/username"]);
/** Paths whose successful responses complete a password change. */
const PASSWORD_SUCCESS_PATHS = new Set(["/change-password", "/set-password", "/admin/set-user-password", "/reset-password"]);
/** Writes whose failure means a credential (current password) was guessed wrong. */
const CREDENTIAL_GUESS_PATHS = new Set(["/change-password"]);

/**
 * A reset token is single use, so the after-hook can no longer resolve it;
 * the before-hook hands the verified target across, keyed by the token.
 */
const resetTargets = new Map<string, string>();

const AFTER_RESULT = { headers: undefined, response: undefined } as {
  headers: Headers | undefined;
  response: Response | undefined;
};

export function createPasswordPolicyHooks(env: Env): {
  before: (hookContext: unknown) => Promise<unknown>;
  after: (hookContext: unknown) => Promise<unknown>;
} {
  const before = async (hookContext: unknown): Promise<unknown> => {
    const payload = readContext(hookContext);
    const { path, body, headers, request } = payload;

    if (PASSWORD_ENTRY_PATHS.has(path)) {
      const password = pickPassword(body);
      if (!password) return undefined; // No password in this request; nothing to validate.
      let userId: string | null = null;
      if (path !== "/admin/create-user" && path !== "/sign-up/email") {
        userId = await passwordWriteTarget(path, payload);
        // Without a verified target the endpoint rejects the call itself;
        // evaluating history against an unproven account would be an oracle.
        if (!userId) return undefined;
        if (path === "/reset-password" && typeof body?.token === "string") {
          if (resetTargets.size > 1_000) resetTargets.clear();
          resetTargets.set(body.token, userId);
        }
      }
      const outcome = await enforcePasswordEntry(env, userId, password, { clientIp: policyClientIp(headers), requestPath: path });
      if (!outcome.passing) reject(outcome.messages);
      return undefined;
    }

    if (PASSWORD_LOGIN_PATHS.has(path)) {
      const userId = await resolveUserId(env, loginIdentity(body));
      if (!userId) return undefined; // Unknown identity: fall through to the login itself.
      const outcome = await evaluateLoginSurface(env, userId, {
        clientIp: policyClientIp(headers),
        requestPath: path,
        geo: geoFromRequest(request),
        method: "password",
        context: { auth_method: "password" },
      });
      if (!outcome.passing) reject(outcome.messages);
      return undefined;
    }

    return undefined;
  };

  const after = async (hookContext: unknown): Promise<unknown> => {
    const payload = readContext(hookContext);
    const { path, body, headers, returned } = payload;
    const succeeded = endpointSucceeded(returned);
    if (PASSWORD_LOGIN_PATHS.has(path)) {
      // Reputation accounting for login outcomes (failures decrement, success
      // increments), keyed on the resolved account so case or username/email
      // variants of one identity share an entry.
      const userId = await resolveUserId(env, loginIdentity(body)).catch(() => null);
      await recordReputationOutcome(env, policyClientIp(headers), userId, succeeded)
        .catch(() => undefined);
      return AFTER_RESULT;
    }
    if (!PASSWORD_SUCCESS_PATHS.has(path)) return AFTER_RESULT;

    const stashedReset = path === "/reset-password" && typeof body?.token === "string"
      ? resetTargets.get(body.token) ?? null : null;
    if (path === "/reset-password" && typeof body?.token === "string") resetTargets.delete(body.token);
    const userId = path === "/reset-password"
      ? stashedReset ?? await passwordWriteTarget(path, payload)
      : await passwordWriteTarget(path, payload);

    if (!succeeded) {
      // A wrong current password is a credential attack against the
      // signed-in account, so it moves reputation the same way a failed
      // login does. Nothing else is recorded for a failed write.
      if (CREDENTIAL_GUESS_PATHS.has(path) && userId) {
        await recordReputationOutcome(env, policyClientIp(headers), userId, false).catch(() => undefined);
      }
      return AFTER_RESULT;
    }
    const password = pickPassword(body);
    if (password && userId) {
      await recordSuccessfulPasswordWrite(env, userId, password).catch(() => undefined);
    }
    return AFTER_RESULT;
  };

  return { before, after };
}

function loginIdentity(body: Record<string, unknown> | null): string | null {
  return typeof body?.email === "string"
    ? body.email
    : typeof body?.username === "string" ? body.username : null;
}

/** The account a typed identifier names, matched the way sign-in matches it (case-insensitively). */
export async function resolveUserId(env: Env, identity: string | null): Promise<string | null> {
  const normalized = identity?.trim().toLowerCase() ?? "";
  if (!normalized || normalized.length > 256) return null;
  const row = await env.DB.prepare(
    'SELECT id FROM "user" WHERE lower(email) = ? OR lower(username) = ? ORDER BY CASE WHEN lower(email) = ? THEN 0 ELSE 1 END LIMIT 1',
  ).bind(normalized, normalized, normalized).first<{ id: string }>();
  return row?.id ?? null;
}
