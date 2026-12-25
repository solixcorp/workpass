/**
 * The authenticator app checked together with the password, before there is a
 * session. Better Auth only verifies a TOTP for somebody it already let in, so
 * the same secret is read here with the same rules (six digits, 30 seconds, one
 * step either way).
 */

import { symmetricDecrypt } from "better-auth/crypto";
import type { Env } from "../env";
import { createAuth } from "../auth/config";
import { consumeBudget } from "../security/rate-budget";
import { constantTimeTokenMatches } from "../security/tokens";
import { base32Decode, hotpCode } from "./hotp";
import { mfaPolicy } from "./policy";
import { recordAcceptedTotp, spendTotp, totpOnceKey, totpSpent } from "../access/app-opening-store";

const PERIOD_MS = 30_000;
/** A right code opens this many password tries at most, so one that was overseen is no way to go on guessing. */
const TRIES_PER_CODE = 3;
const BASE32_PREFIX = "base32:";

/** Whether this deployment lets anyone use an authenticator app at all. The same for every account. */
export const authenticatorAllowed = (env: Env): boolean => mfaPolicy(env).allow.totp;

async function confirmedSecret(env: Env, userId: string): Promise<string | null> {
  const row = await env.DB.prepare(
    `SELECT t.secret AS secret, t.verified AS verified FROM "twoFactor" t JOIN "user" u ON u.id = t."userId"
     WHERE t."userId" = ? AND u."twoFactorEnabled" = 1 LIMIT 1`,
  ).bind(userId).first<{ secret: string | null; verified: number | boolean | null }>();
  return row?.secret && row.verified !== 0 && row.verified !== false ? row.secret : null;
}

/** Does this account have an authenticator app it can answer with? */
export async function hasAuthenticator(env: Env, userId: string): Promise<boolean> {
  return authenticatorAllowed(env) && (await confirmedSecret(env, userId).catch(() => null)) !== null;
}

/**
 * False for a wrong code, an account without an app, no account at all, and anything that went wrong.
 * `uses`: how often one code may count, with every place that asks together. Once where the code is the only proof.
 */
export async function authenticatorCodeValid(env: Env, userId: string | null, code: string, uses = TRIES_PER_CODE): Promise<boolean> {
  try {
    if (!authenticatorAllowed(env)) return false;
    const sealed = await confirmedSecret(env, userId ?? "");
    if (!sealed || !/^\d{6}$/.test(code)) return false;
    const { secretConfig } = await createAuth(env).$context;
    const secret = await symmetricDecrypt({ key: secretConfig, data: sealed });
    const key = secret.startsWith(BASE32_PREFIX)
      ? base32Decode(secret.slice(BASE32_PREFIX.length))
      : new TextEncoder().encode(secret);
    const now = Math.floor(Date.now() / PERIOD_MS);
    let matched: number | null = null;
    for (const step of [now - 1, now, now + 1]) {
      if (constantTimeTokenMatches(code, await hotpCode(key, step))) matched = step;
    }
    if (matched === null || !userId) return false;
    // A code that opened a sign-in is over. With a password beside it, the sign-in spends it once that was right too.
    const once = await totpOnceKey(env, userId, code);
    if (uses === 1 ? !await spendTotp(env, once) : await totpSpent(env, once)) return false;
    // The counter outlives the code by far: a code is good for 90 seconds, a window is ten minutes or more.
    const used = await consumeBudget(env, `totp_with_password:${userId}:${matched}`, uses, 24 * 60 * 60 * 1000);
    if (!used?.allowed) return false;
    await recordAcceptedTotp(env, userId, code);
    return true;
  } catch {
    return false;
  }
}
