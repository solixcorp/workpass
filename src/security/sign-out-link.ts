/**
 * The "sign out everywhere" links in mails and text messages about a risky
 * sign-in: POST /api/sign-out-link ends every session of the account the link
 * was made for, without signing in first. The link can only sign out, never
 * in, so holding one gives no access.
 *
 * The mail carries `/sign-out#<token>`: 128 random bits in the URL fragment.
 * Its page signs out as soon as it is open, because the button in the mail was
 * the decision: a scanner that only fetches the address changes nothing, one
 * that runs the page signs the owner out, which costs them a sign-in.
 *
 * A text message carries `/t/<code>` instead: 8 characters, short enough for one
 * SMS. Being short it could be guessed, so its page asks for one press first,
 * wrong codes from every address share one budget, and only a keyed digest is
 * stored. Both belong to one row: whichever is pressed first, the other says
 * it was done already.
 */

import { Hono } from "hono";
import type { Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import { insertAuditEvent } from "../audit/store";
import { appSessionSnapshot, logoutUserFromApps } from "../oauth/app-logout";
import { sha256Hex } from "../oauth/device-flow";
import { ensureOAuth1Tables } from "../oauth1/store";
import { readShortCode, SHORT_CODE_ALPHABET, SHORT_CODE_LENGTH, type ShortCodeKind } from "../../web/src/lib/short-code";
import { requireSameOrigin } from "./authorization";
import { consumeBudget, releaseBudget, requestClientIp } from "./rate-budget";

const DAY_MS = 24 * 60 * 60 * 1000;
const VALID_MS = 7 * DAY_MS;
const PATH = "/api/sign-out-link";
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const PER_IP = 20;
const WINDOW_MS = 10 * 60 * 1000;
/** Short codes tried from all addresses together in a window that were not right. */
export const WRONG_CODES_PER_WINDOW = 100;
const WRONG_CODES = "sign-out-code:wrong";
const DRAWS = 5;

const utf8 = new TextEncoder();
const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * Each character uniformly from the alphabet: a byte that would favour its first characters is drawn
 * again. The last one then keeps its pair of neighbours and takes the kind as its place, even or odd.
 */
export function drawShortCode(kind: ShortCodeKind): string {
  const size = SHORT_CODE_ALPHABET.length;
  const fair = 256 - (256 % size);
  const picks: number[] = [];
  while (picks.length < SHORT_CODE_LENGTH) {
    for (const byte of crypto.getRandomValues(new Uint8Array(SHORT_CODE_LENGTH))) {
      if (byte < fair && picks.length < SHORT_CODE_LENGTH) picks.push(byte % size);
    }
  }
  picks[SHORT_CODE_LENGTH - 1] = (picks[SHORT_CODE_LENGTH - 1]! & ~1) | (kind === "password" ? 1 : 0);
  return picks.map((index) => SHORT_CODE_ALPHABET[index]).join("");
}

/** Keyed, so a copy of the table cannot be tried against all 2^40 codes. */
async function shortDigest(env: Env, code: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", utf8.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, utf8.encode(`sign-out-code-v1:${code}`)));
}

export interface SignOutLinks {
  /** `/sign-out#<token>`, for the mail. */
  mail: string;
  /** `/t/<code>`, for the text message, when one was asked for. */
  text: string | null;
}

/**
 * New links for one incident, or null when they cannot be stored: the alert then goes out without
 * them. The short one is made only for a text message that will be sent (`text`), as the kind of page
 * it opens.
 */
export async function createSignOutLinks(
  env: Env, userId: string, destination?: { email: string; phone: string | null }, text?: ShortCodeKind,
): Promise<SignOutLinks | null> {
  try {
    const origin = new URL(env.AUTH_BASE_URL).origin;
    let kind = text;
    for (let draw = 1; ; draw++) {
      // 128 random bits.
      const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
        .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const code = kind ? drawShortCode(kind) : null;
      const now = Date.now();
      const values = [await sha256Hex(token), userId, new Date(now).toISOString(), new Date(now + VALID_MS).toISOString(), ...(code ? [await shortDigest(env, code)] : [])];
      // A mail-only link names no new column.
      const columns = `token_digest, user_id, created_at, expires_at${code ? ", short_digest" : ""}`;
      const places = values.map(() => "?").join(", ");
      const insertion = destination
        ? env.DB.prepare(`INSERT INTO sign_out_links (${columns})
          SELECT ${places} FROM "user" WHERE id = ? AND email = ? AND "phoneNumber" IS ?`)
          .bind(...values, userId, destination.email, destination.phone)
        : env.DB.prepare(`INSERT INTO sign_out_links (${columns}) VALUES (${places})`).bind(...values);
      try {
        if (!(await insertion.run()).meta.changes) return null;
      } catch (error) {
        if (!code) throw error;
        // Another link, live or kept a day past its expiry, has the same short code: draw again.
        if (draw < DRAWS && error instanceof Error && /UNIQUE/i.test(error.message) && error.message.includes("short_digest")) continue;
        // Without the short link the mail keeps its own, and the text message says what to do without one.
        console.error("Short sign-out link could not be stored", { name: error instanceof Error ? error.name : "UnknownError" });
        kind = undefined;
        continue;
      }
      return { mail: `${origin}/sign-out#${token}`, text: code ? `${origin}/t/${code}` : null };
    }
  } catch (error) {
    console.error("Sign-out link could not be stored", { name: error instanceof Error ? error.name : "UnknownError" });
    return null;
  }
}

/** The mail's link alone. */
export async function createSignOutLink(env: Env, userId: string, destination?: { email: string; phone: string | null }): Promise<string | null> {
  return (await createSignOutLinks(env, userId, destination))?.mail ?? null;
}

/** Rows stay a day past expiry; the answer for them is the same as for no row. */
export async function cleanupSignOutLinks(env: Env, now: Date): Promise<void> {
  await env.DB.prepare("DELETE FROM sign_out_links WHERE expires_at <= ?").bind(new Date(now.getTime() - DAY_MS).toISOString()).run();
}

/**
 * Claim the link and end everything the account is signed in to, in one
 * transaction: when any part fails the link is unused again, and nobody can
 * see it as used while a session is still alive. Returns the number of ended
 * sessions, or null when another request claimed the link first.
 */
async function claimAndRevoke(env: Env, digest: string, userId: string): Promise<number | null> {
  const now = new Date().toISOString();
  const claimed = "EXISTS (SELECT 1 FROM sign_out_links WHERE token_digest = ? AND used_at = ?)";
  const revoke = (sql: string, ...params: unknown[]) => env.DB.prepare(`${sql} AND ${claimed}`).bind(...params, digest, now);
  const [claim, , , sessions] = await env.DB.batch([
    env.DB.prepare("UPDATE sign_out_links SET used_at = ? WHERE token_digest = ? AND used_at IS NULL AND expires_at > ?").bind(now, digest, now),
    revoke('UPDATE "oauthAccessToken" SET revoked = ? WHERE "userId" = ? AND revoked IS NULL', Date.now(), userId),
    revoke('UPDATE "oauthRefreshToken" SET revoked = ?, "rotationReplayResponse" = NULL, "rotationReplayExpiresAt" = NULL WHERE "userId" = ? AND revoked IS NULL', Date.now(), userId),
    env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ? AND ${claimed} RETURNING id`).bind(userId, digest, now),
    // An intruder may have marked their own device as trusted.
    revoke("UPDATE trusted_devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", now, userId),
    revoke("DELETE FROM oauth1_access_tokens WHERE user_id = ?", userId),
    revoke("DELETE FROM oauth1_temporary_tokens WHERE user_id = ?", userId),
    // Issued to a session but redeemable without it.
    revoke("DELETE FROM custom_auth_codes WHERE user_id = ?", userId),
    revoke("UPDATE pam_issued_grants SET revoked_at = ? WHERE user_id = ? AND protocol = 'rdp' AND consumed_at IS NULL AND revoked_at IS NULL", now, userId),
  ]);
  return claim!.meta.changes === 1 ? sessions!.results.length : null;
}

async function audit(env: Env, userId: string, outcome: "success" | "failure", sessionCount?: number): Promise<void> {
  // No actor: whoever holds the link pressed it, and that is not proof of being the account's owner.
  await insertAuditEvent(env, {
    id: crypto.randomUUID(), actor_user_id: null, target_user_id: userId,
    event_type: "identity.user.sessions_revoke.success_or_failure", outcome, request_path: PATH,
    event_context: { via: "sign_out_link", ...(sessionCount === undefined ? {} : { sessionCount }) },
  }).catch((error) => {
    // The person is signed out either way; the answer must say so.
    console.error("Sign-out link audit event could not be recorded", { name: error instanceof Error ? error.name : "UnknownError" });
  });
}

export const signOutLinkRoutes = new Hono<{ Bindings: Env }>();

type Ctx = Context<{ Bindings: Env }>;
const invalid = (c: Ctx) => c.json({ error: "링크가 올바르지 않거나 만료됐어요.", code: "invalid_link" }, 404);
const unavailable = (c: Ctx) => c.json({ error: "지금은 로그아웃할 수 없어요. 잠시 후 다시 시도해 주세요.", code: "unavailable" }, 503);

const limited = (c: Ctx, retryAfter: number) =>
  c.json({ error: "시도가 너무 많아요. 잠시 후 다시 시도해 주세요.", code: "rate_limited" }, 429, { "Retry-After": String(retryAfter) });

type Link = { token_digest: string; user_id: string; used_at: string | null };

/**
 * Body `{token}` from the mail's page or `{code}` from the text message's. Each kind has its own budget
 * per address, so wrong codes never hold up a mail link.
 */
signOutLinkRoutes.post(PATH, async (c, next) => {
  c.header("Cache-Control", "no-store");
  const rejection = requireSameOrigin(c);
  if (rejection) {
    rejection.headers.set("Cache-Control", "no-store");
    return rejection;
  }
  await next();
}, bodyLimit({ maxSize: 1024, onError: (c) => invalid(c as Ctx) }), async (c) => {
  const body = await c.req.json().catch(() => null) as { token?: unknown; code?: unknown } | null;
  const short = typeof body === "object" && body !== null && "code" in body;
  const budget = await consumeBudget(c.env, `${short ? "sign-out-code" : "sign-out-link"}:${requestClientIp(c.req.raw)}`, PER_IP, WINDOW_MS);
  if (!budget) return unavailable(c);
  if (!budget.allowed) return limited(c, budget.retryAfter);

  let userId: string | undefined;
  try {
    const now = new Date().toISOString();
    let link: Link | null;
    if (short) {
      const code = typeof body.code === "string" ? readShortCode(body.code) : null;
      if (!code) return invalid(c);
      // Every code tried counts against all addresses together until it proves right, so spreading the
      // guesses over many addresses buys nothing. A right one gives its place back.
      const wrong = await consumeBudget(c.env, WRONG_CODES, WRONG_CODES_PER_WINDOW, WINDOW_MS);
      if (!wrong) return unavailable(c);
      if (!wrong.allowed) return limited(c, wrong.retryAfter);
      link = await c.env.DB.prepare("SELECT token_digest, user_id, used_at FROM sign_out_links WHERE short_digest = ? AND expires_at > ?")
        .bind(await shortDigest(c.env, code), now).first<Link>();
      if (!link) return invalid(c);
      await releaseBudget(c.env, WRONG_CODES, WINDOW_MS);
    } else {
      const token = body?.token;
      if (typeof token !== "string" || !TOKEN_PATTERN.test(token)) return invalid(c);
      link = await c.env.DB.prepare("SELECT token_digest, user_id, used_at FROM sign_out_links WHERE token_digest = ? AND expires_at > ?")
        .bind(await sha256Hex(token), now).first<Link>();
      if (!link) return invalid(c);
    }
    if (link.used_at) return c.json({ ok: true, again: true });
    userId = link.user_id;
    const digest = link.token_digest;

    await ensureOAuth1Tables(c.env.DB);
    // Before the sessions go: their foreign keys take the evidence of which apps to tell.
    const snapshot = await appSessionSnapshot(c.env, userId);
    const sessionCount = await claimAndRevoke(c.env, digest, userId);
    if (sessionCount === null) return c.json({ ok: true, again: true });

    // Once more with the same snapshot: a later press would no longer know which sessions the apps held.
    let apps = await logoutUserFromApps(c.env, userId, { reason: "sign_out_link", snapshot });
    if (apps.error) apps = await logoutUserFromApps(c.env, userId, { reason: "sign_out_link", snapshot });
    if (apps.error) {
      // Everything here is already ended, but no app was told: let the person press again.
      await c.env.DB.prepare("UPDATE sign_out_links SET used_at = NULL WHERE token_digest = ?").bind(digest).run();
      await audit(c.env, userId, "failure", sessionCount);
      return unavailable(c);
    }
    await audit(c.env, userId, "success", sessionCount);
    return c.json({ ok: true, again: false });
  } catch (error) {
    reportRequestFailure(error);
    if (userId) await audit(c.env, userId, "failure");
    return unavailable(c);
  }
});
