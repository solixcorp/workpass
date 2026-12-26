/**
 * Which browser a sign-in came from. A successful sign-in leaves a random id in
 * a first-party cookie (HttpOnly, SameSite=Lax, host-only, at most 400 days,
 * renewed at every sign-in). The server keeps only a keyed digest of it per
 * account, beside the session and the sign-in record, so two accounts signed in
 * from one browser cannot be linked from the data.
 *
 * It says which sign-ins are one device on the device pages, and which earlier
 * session a new sign-in of the same browser and account replaces. It never
 * authenticates anybody, never stands in for a second factor, and is
 * never logged or sent back except in its own cookie. A malformed or forged
 * value is replaced. An impersonated session is never given one.
 */

import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { parse } from "hono/utils/cookie";
import type { Env } from "../env";
import { hashSessionToken } from "../users/login-history";
import { sessionChallengeBlocks } from "./step-up";

const MAX_AGE_SECONDS = 400 * 24 * 60 * 60;
/** A sign-in that came back cross-site (a SAML POST) gets its browser on the next same-site request. */
const PENDING_MAX_AGE_SECONDS = 600;
const VALUE = /^([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/;
const SESSION_COOKIES = new Set(["better-auth.session_token", "__Secure-better-auth.session_token"]);

const encoder = new TextEncoder();
const secureOrigin = (env: Env) => new URL(env.AUTH_BASE_URL).protocol === "https:";
export const browserCookieName = (env: Env) => (secureOrigin(env) ? "__Host-workpass-browser" : "workpass-browser");
const pendingCookieName = (env: Env) => (secureOrigin(env) ? "__Host-workpass-browser-pending" : "workpass-browser-pending");

const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function mac(env: Env, purpose: "cookie" | "digest" | "device", message: string): Promise<Uint8Array> {
  const root = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(`workpass:browser-device:${purpose}:v1`) },
    root, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}

function sameText(a: string, b: string): boolean {
  let difference = a.length ^ b.length;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) difference |= (a.charCodeAt(index) || 0) ^ (b.charCodeAt(index) || 0);
  return difference === 0;
}

const cookieValue = async (env: Env, id: string) => `${id}.${base64url(await mac(env, "cookie", id))}`;

/** The browser id the cookie carries, when it is one this server issued; null otherwise. */
export async function readBrowserId(env: Env, value: string | undefined | null): Promise<string | null> {
  const match = typeof value === "string" ? VALUE.exec(value) : null;
  if (!match) return null;
  return sameText(await cookieValue(env, match[1]!), value!) ? match[1]! : null;
}

/** What is stored: the id under a key of this server, scoped to the account. */
export async function browserDigest(env: Env, userId: string, browserId: string): Promise<string> {
  return Array.from(await mac(env, "digest", `${userId}\n${browserId}`), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** The account-scoped digest, after the caller authenticates the account and verifies this browser's cookie. */
export async function signedBrowserDigest(env: Env, userId: string, request: Request): Promise<string | null> {
  const id = await requestBrowserId(env, request);
  return id ? browserDigest(env, userId, id) : null;
}

export async function requestBrowserId(env: Env, request: Request): Promise<string | null> {
  const name = browserCookieName(env);
  const cookie = request.headers.get("cookie");
  return cookie ? readBrowserId(env, parse(cookie, name)[name]) : null;
}

/** What a page gets to tell one device from another: neither the cookie nor the stored digest. */
export async function deviceRef(env: Env, digest: string): Promise<string> {
  return base64url((await mac(env, "device", digest)).slice(0, 16));
}

const cookieLine = (env: Env, name: string, value: string, maxAge: number) =>
  `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secureOrigin(env) ? "; Secure" : ""}`;

/** The raw token of a session cookie the response sets (not one it clears). */
function issuedSessionToken(headers: Headers): string | null {
  for (const line of headers.getSetCookie()) {
    const pair = line.split(";", 1)[0]!;
    const index = pair.indexOf("=");
    if (index <= 0 || !SESSION_COOKIES.has(pair.slice(0, index).trim())) continue;
    const raw = pair.slice(index + 1).trim();
    let decoded: string;
    try { decoded = decodeURIComponent(raw); } catch { continue; }
    const token = decoded.split(".", 1)[0];
    if (token && /max-age=0(?:;|$)/i.test(line.replace(/\s/g, "")) === false) return token;
  }
  return null;
}

/** The session token the request's own cookie names, with its signature checked when `verified`. */
async function sentSessionToken(c: Context<{ Bindings: Env }>, verified: boolean): Promise<string | null> {
  for (const name of SESSION_COOKIES) {
    const value = getCookie(c, name);
    if (!value) continue;
    const dot = value.lastIndexOf(".");
    const token = dot > 0 ? value.slice(0, dot) : value;
    if (!verified) return token;
    if (dot <= 0) return null;
    const key = await crypto.subtle.importKey("raw", encoder.encode(c.env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const expected = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(token)))));
    return sameText(value.slice(dot + 1), expected) ? token : null;
  }
  return null;
}

/** A cross-site request does not carry a SameSite=Lax cookie even when the browser has one. */
function crossSite(c: Context<{ Bindings: Env }>): boolean {
  const site = c.req.header("sec-fetch-site");
  if (site) return site === "cross-site";
  const origin = c.req.header("origin");
  return !!origin && origin !== new URL(c.env.AUTH_BASE_URL).origin;
}

/**
 * After every response: a session the response has just issued gets the
 * browser it was issued to, and once it owes nothing more it replaces that
 * browser's earlier session of the same account. Never fails the response.
 */
export async function settleBrowserDevice(c: Context<{ Bindings: Env }>): Promise<void> {
  try {
    const issued = issuedSessionToken(c.res.headers);
    if (!issued) {
      if (getCookie(c, pendingCookieName(c.env))) {
        const token = await sentSessionToken(c, true);
        if (token) {
          c.header("Set-Cookie", cookieLine(c.env, pendingCookieName(c.env), "", 0), { append: true });
          await attribute(c, token, true);
        }
      }
      return;
    }
    // Leaving an impersonation hands the administrator's own session back: no sign-in.
    if (c.req.path.replace(/\/+$/, "") === "/api/auth/admin/stop-impersonating") return;
    if (issued === await sentSessionToken(c, false)) return;
    await attribute(c, issued, false);
  } catch (error) {
    console.warn("Browser device attribution failed", { name: error instanceof Error ? error.name : "UnknownError" });
  }
}

async function attribute(c: Context<{ Bindings: Env }>, token: string, deferred: boolean): Promise<void> {
  const { env } = c;
  const session = await env.DB.prepare(
    'SELECT "userId" AS userId, "impersonatedBy" AS impersonatedBy, "browserDigest" AS digest, "createdAt" AS createdAt FROM "session" WHERE token = ? LIMIT 1',
  ).bind(token).first<{ userId: string; impersonatedBy: string | null; digest: string | null; createdAt: string | number }>();
  if (!session || session.impersonatedBy || session.digest) return;
  if (deferred && !(Date.now() - new Date(session.createdAt).getTime() <= PENDING_MAX_AGE_SECONDS * 1000)) return;
  let id = await readBrowserId(env, getCookie(c, browserCookieName(env)));
  if (!id) {
    if (!deferred && crossSite(c)) {
      c.header("Set-Cookie", cookieLine(env, pendingCookieName(env), "1", PENDING_MAX_AGE_SECONDS), { append: true });
      return;
    }
    id = base64url(crypto.getRandomValues(new Uint8Array(32)));
  }
  const digest = await browserDigest(env, session.userId, id);
  const marked = await env.DB.prepare(
    'UPDATE "session" SET "browserDigest" = ? WHERE token = ? AND "browserDigest" IS NULL AND "impersonatedBy" IS NULL',
  ).bind(digest, token).run();
  if (!marked.meta.changes) return;
  await env.DB.prepare(`UPDATE trusted_devices SET browser_digest = ? WHERE user_id = ? AND browser_digest IS NULL
    AND revoked_at IS NULL AND id = (SELECT coalesce(lifetimeTrustDeviceId, trustedDeviceId) FROM "session" WHERE token = ?)`)
    .bind(digest, session.userId, token).run();
  await env.DB.prepare("UPDATE login_history SET browser_digest = ? WHERE user_id = ? AND session_token_hash = ? AND browser_digest IS NULL")
    .bind(digest, session.userId, await hashSessionToken(token)).run().catch(() => undefined);
  c.header("Set-Cookie", cookieLine(env, browserCookieName(env), await cookieValue(env, id), MAX_AGE_SECONDS), { append: true });
  await endEarlierBrowserSessions(env, token, c.req.raw);
}

/** A second factor the sign-in still owes: an open or lapsed challenge, or one the account requires that no challenge asks for yet. */
export async function owesFactor(env: Env, userId: string, token: string, request: Request | null): Promise<boolean> {
  if (await sessionChallengeBlocks(env, token)) return true;
  const { loginRequiresSecondFactor } = await import("../mfa/policy");
  const { baselineMfaState } = await import("../mfa/second-factor");
  const user = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1').bind(userId).first<{ role: string | null }>();
  const baseline = await baselineMfaState(env, { user: { id: userId, role: user?.role ?? null }, session: { token } }, request);
  return baseline === "privileged_passkey" || (baseline === "unverified" && await loginRequiresSecondFactor(env, userId));
}

const SIDE_TABLES = ["oauthAccessToken", "oauthRefreshToken", "account_session_contexts", "saml_active_sessions", "app_openings", "oauth_device_grants", "oauth_ciba_requests"] as const;

/**
 * The sign-in of `token` is complete: the earlier sessions of the same browser
 * and account end. Apps keep working: the newest earlier session keeps its id
 * (the `sid` its apps' tokens, logout and introspection name) and takes over
 * the new sign-in's token, times and place, so the old token stops working the
 * moment the new one is in use. Any further earlier sessions hand their apps to
 * it and are removed. No app is signed out and nobody is told: this is the same
 * person signing in again in the same browser.
 *
 * Nothing that proved something for an earlier token moves: factor proofs,
 * challenges, network and hardware bindings stay with the old token (which no
 * longer exists), and of the app openings only an app already open without a
 * factor of its own (`gateway_active`, no `verified_method`) moves, never past
 * the new expiry. A sign-in that still owes a factor changes nothing. Expired
 * earlier sessions are left as they are: their app tokens are not revived.
 */
export async function endEarlierBrowserSessions(env: Env, token: string, request: Request | null = null): Promise<number> {
  const db = env.DB;
  const current = await db.prepare('SELECT * FROM "session" WHERE token = ? LIMIT 1').bind(token).first<Record<string, unknown>>();
  if (!current || typeof current.browserDigest !== "string" || current.impersonatedBy) return 0;
  const userId = current.userId as string;
  const time = (value: unknown) => new Date(value as string | number).getTime() || 0;
  const expiresAt = time(current.expiresAt);
  if (!(expiresAt > Date.now()) || await owesFactor(env, userId, token, request)) return 0;
  const earlier = await db.prepare(
    `SELECT id, token, "expiresAt" AS expiresAt, "createdAt" AS createdAt, COALESCE("updatedAt", "createdAt") AS activeAt FROM "session"
     WHERE "userId" = ? AND "browserDigest" = ? AND token != ? AND "impersonatedBy" IS NULL LIMIT 200`,
  ).bind(userId, current.browserDigest, token).all<{ id: string; token: string; expiresAt: string | number; createdAt: string | number; activeAt: string | number }>();
  // Only what came before and still works: a later sign-in of the browser is never handed to an earlier one.
  const live = earlier.results
    .filter((row) => time(row.createdAt) <= time(current.createdAt) && time(row.expiresAt) > Date.now())
    .sort((a, b) => time(b.activeAt) - time(a.activeAt));
  const [keeper, ...others] = live;
  if (!keeper) return 0;
  const tables = new Set((await db.prepare(
    `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${SIDE_TABLES.map(() => "?").join(", ")})`,
  ).bind(...SIDE_TABLES).all<{ name: string }>()).results.map((row) => row.name));
  const has = (table: (typeof SIDE_TABLES)[number]) => tables.has(table);
  const statements: D1PreparedStatement[] = [];
  const oldTokens = JSON.stringify(live.map((row) => row.token));
  const otherIds = JSON.stringify(others.map((row) => row.id));
  const newId = current.id as string;

  // Only while the earlier session is still there as it was read: one signed out meanwhile is not
  // taken over, and the new sign-in then stays as it is.
  const alive = 'EXISTS (SELECT 1 FROM "session" WHERE id = ? AND token = ? AND "userId" = ? AND "impersonatedBy" IS NULL)';
  const aliveArgs = [keeper.id, keeper.token, userId];
  for (const table of ["oauthAccessToken", "oauthRefreshToken"] as const) {
    // Before the delete below, which would clear them.
    if (has(table)) statements.push(db.prepare(`UPDATE "${table}" SET "sessionId" = ? WHERE "sessionId" = ? AND ${alive}`).bind(keeper.id, newId, ...aliveArgs));
  }
  statements.push(db.prepare(`DELETE FROM "session" WHERE id = ? AND token = ? AND ${alive}`).bind(newId, token, ...aliveArgs));
  const columns = Object.keys(current).filter((column) => column !== "id");
  const takeOver = statements.push(db.prepare(
    `UPDATE "session" SET ${columns.map((column) => `"${column.replace(/"/g, '""')}" = ?`).join(", ")} WHERE id = ? AND token = ? AND "userId" = ? AND changes() = 1`,
  ).bind(...columns.map((column) => current[column] ?? null), keeper.id, keeper.token, userId));
  // Everything below only once the earlier session holds the new token.
  const took = 'EXISTS (SELECT 1 FROM "session" WHERE id = ? AND token = ?)';
  for (const table of ["oauthAccessToken", "oauthRefreshToken"] as const) {
    if (has(table)) {
      statements.push(db.prepare(`UPDATE "${table}" SET "sessionId" = ? WHERE "sessionId" IN (SELECT value FROM json_each(?)) AND ${took}`)
        .bind(keeper.id, otherIds, keeper.id, token));
    }
  }
  for (const table of ["oauth_device_grants", "oauth_ciba_requests"] as const) {
    if (has(table)) statements.push(db.prepare(`UPDATE ${table} SET session_id = ? WHERE session_id = ? AND ${took}`).bind(keeper.id, newId, keeper.id, token));
  }
  if (has("account_session_contexts")) {
    // The account the person had switched to stays, unless the new sign-in already chose one.
    statements.push(db.prepare(`UPDATE OR IGNORE account_session_contexts SET session_token = ? WHERE session_token = ? AND ${took}`)
      .bind(token, keeper.token, keeper.id, token));
    statements.push(db.prepare(`UPDATE account_session_contexts SET session_id = ? WHERE session_token = ? AND ${took}`).bind(keeper.id, token, keeper.id, token));
  }
  if (has("saml_active_sessions")) {
    statements.push(db.prepare(`UPDATE saml_active_sessions SET session_token = ? WHERE session_token IN (SELECT value FROM json_each(?)) AND logged_out_at IS NULL AND ${took}`)
      .bind(token, oldTokens, keeper.id, token));
  }
  if (has("app_openings")) {
    statements.push(db.prepare(`UPDATE app_openings SET session_token = ?, expires_at = min(expires_at, ?)
      WHERE session_token IN (SELECT value FROM json_each(?)) AND user_id = ? AND state = 'gateway_active' AND verified_method IS NULL AND ${took}`)
      .bind(token, expiresAt, oldTokens, userId, keeper.id, token));
  }
  statements.push(db.prepare(`DELETE FROM "session" WHERE id IN (SELECT value FROM json_each(?)) AND "userId" = ? AND ${took}`).bind(otherIds, userId, keeper.id, token));
  if (has("account_session_contexts")) {
    statements.push(db.prepare(`DELETE FROM account_session_contexts WHERE session_token IN (SELECT value FROM json_each(?))
      AND NOT EXISTS (SELECT 1 FROM "session" WHERE token = account_session_contexts.session_token)`).bind(oldTokens));
  }
  const results = await db.batch(statements);
  return results[takeOver - 1]?.meta.changes ? live.length : 0;
}
