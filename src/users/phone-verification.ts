/**
 * Proving that a phone number is the person's own: a six-digit code sent by SMS
 * to a proposed number or one already saved. A replacement is stored only
 * after it is proven, and can then receive second-factor codes.
 *
 * This is deliberately not the better-auth phone-number plugin's flow: that
 * one signs the caller in when the code is right, which would make a text
 * message a way around the password and the second factor. These endpoints
 * only ever update the signed-in account.
 */

import type { Env } from "../env";
import { sendSmsCode } from "../mfa/otp-senders";
import { checkKoreaAiTelVerification, createKoreaAiTelVerification, KoreaAiTelRateLimitError } from "../sms/koreaaitel";
import { smsOtpAvailable, usesKoreaAiTel } from "../sms/verification";
import { consumeBudgets } from "../security/rate-budget";
import { selfEditParameters, selfEditPredicate } from "./profile-lock";

const CODE_TTL_MS = 10 * 60_000;
const RESEND_AFTER_MS = 60_000;
const MAX_SENDS_PER_HOUR = 5;
const MAX_SENDS_PER_DAY = 15;
const MAX_DESTINATION_SENDS_PER_HOUR = 3 * MAX_SENDS_PER_HOUR;
const MAX_DESTINATION_SENDS_PER_DAY = 3 * MAX_SENDS_PER_DAY;
const MAX_GLOBAL_SENDS_PER_DAY = 1_000;
const MAX_ATTEMPTS = 5;
const KAT_PREFIX = "kat:";
const SENDING_PREFIX = "sending:";

async function keyedHash(env: Env, value: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`phone-verification:${value}`));
  return [...new Uint8Array(signature)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function sameString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export type SendOutcome =
  | { ok: true; expiresInSeconds: number }
  | { ok: false; reason: "no_number" | "already_verified" | "unavailable" | "budget_unavailable" | "too_soon" | "too_many" | "delivery_failed"; retryAfterSeconds?: number };

type PhoneChange = { phone: string; session: string };

export async function sendPhoneCode(env: Env, userId: string, change?: PhoneChange): Promise<SendOutcome> {
  const user = await env.DB.prepare('SELECT "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?')
    .bind(userId).first<{ phone: string | null; verified: number | null }>();
  const phone = change?.phone ?? user?.phone;
  if (!user || !phone) return { ok: false, reason: "no_number" };
  if (phone === user.phone && user.verified === 1) return { ok: false, reason: "already_verified" };
  if (!smsOtpAvailable(env)) return { ok: false, reason: "unavailable" };

  const now = Date.now();
  const open = await env.DB.prepare("SELECT code_hash AS hash, sent_at AS sentAt, window_start AS windowStart, sends_in_window AS sends FROM phone_verifications WHERE user_id = ?")
    .bind(userId).first<{ hash: string; sentAt: string; windowStart: string; sends: number }>();
  let windowStart = new Date(now).toISOString();
  let sends = 1;
  if (open) {
    const sinceLast = now - Date.parse(open.sentAt);
    if (sinceLast < RESEND_AFTER_MS) return { ok: false, reason: "too_soon", retryAfterSeconds: Math.ceil((RESEND_AFTER_MS - sinceLast) / 1000) };
    if (now - Date.parse(open.windowStart) < 60 * 60_000) {
      if (open.sends >= MAX_SENDS_PER_HOUR) return { ok: false, reason: "too_many", retryAfterSeconds: Math.ceil((Date.parse(open.windowStart) + 60 * 60_000 - now) / 1000) };
      windowStart = open.windowStart;
      sends = open.sends + 1;
    }
  }
  // Reserve the send before contacting the provider. The current challenge stays
  // usable until its replacement arrives, including during a rejected resend.
  const previousHash = open?.hash ?? SENDING_PREFIX + crypto.randomUUID();
  const sentAt = new Date(now).toISOString();
  let expiresAt = now + CODE_TTL_MS;
  const currentUser = `SELECT id FROM "user" WHERE id = ? AND "phoneNumber" IS ? AND "phoneNumberVerified" IS ?
    ${change ? `AND ${selfEditPredicate}` : ""}`;
  const currentParams = [userId, user.phone, user.verified, ...(change ? selfEditParameters(env, "phoneNumber") : [])];
  const reserve = open
    ? env.DB.prepare(`UPDATE phone_verifications SET sent_at = ?, window_start = ?, sends_in_window = ?
        WHERE user_id = ? AND code_hash = ? AND sent_at = ? AND EXISTS (${currentUser})`)
        .bind(sentAt, windowStart, sends, userId, previousHash, open.sentAt, ...currentParams)
    : env.DB.prepare(`INSERT INTO phone_verifications (user_id, phone, code_hash, attempts, sent_at, expires_at, window_start, sends_in_window)
        SELECT ?, ?, ?, 0, ?, ?, ?, ? WHERE EXISTS (${currentUser}) ON CONFLICT(user_id) DO NOTHING`)
        .bind(userId, phone, previousHash, sentAt, new Date(expiresAt).toISOString(), windowStart, sends, ...currentParams);
  const reserved = await reserve.run();
  if (!reserved.meta.changes) return { ok: false, reason: "too_soon", retryAfterSeconds: RESEND_AFTER_MS / 1000 };

  const release = () => open
    ? env.DB.prepare(`UPDATE phone_verifications SET sent_at = ?, window_start = ?, sends_in_window = ?
        WHERE user_id = ? AND code_hash IN (?, '') AND sent_at = ?`).bind(open.sentAt, open.windowStart, open.sends, userId, previousHash, sentAt).run()
    : env.DB.prepare("DELETE FROM phone_verifications WHERE user_id = ? AND code_hash = ? AND sent_at = ?").bind(userId, previousHash, sentAt).run();

  // A different account can target the same destination. Each account counts
  // its own sends to a destination, so nobody can use up another person's
  // number; the shared ceiling per destination is higher and stops many
  // accounts pumping one number. All are spent together or not at all.
  // Successful verification, removals and resends never reset them.
  const hour = 60 * 60_000;
  const day = 24 * hour;
  const destination = await keyedHash(env, phone);
  const budget = await consumeBudgets(env, [
    [`profile-phone-account:${userId}`, MAX_SENDS_PER_HOUR, hour],
    [`profile-phone-account-day:${userId}`, MAX_SENDS_PER_DAY, day],
    [`profile-phone-destination-account:${destination}:${userId}`, MAX_SENDS_PER_HOUR, hour],
    [`profile-phone-destination-account-day:${destination}:${userId}`, MAX_SENDS_PER_DAY, day],
    [`profile-phone-destination:${destination}`, MAX_DESTINATION_SENDS_PER_HOUR, hour],
    [`profile-phone-destination-day:${destination}`, MAX_DESTINATION_SENDS_PER_DAY, day],
    ["profile-phone-global-day", MAX_GLOBAL_SENDS_PER_DAY, day],
  ]);
  if (!budget?.allowed) {
    await release();
    return budget ? { ok: false, reason: "too_many", retryAfterSeconds: budget.retryAfter } : { ok: false, reason: "budget_unavailable" };
  }

  let hash: string;
  try {
    if (usesKoreaAiTel(env)) {
      const verification = await createKoreaAiTelVerification(env, phone, CODE_TTL_MS / 1000);
      hash = KAT_PREFIX + verification.verificationId;
      expiresAt = Math.min(expiresAt, verification.expiresAt);
    } else {
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0]! % 1_000_000).padStart(6, "0");
      hash = await keyedHash(env, `${userId}:${phone}:${code}`);
      await sendSmsCode(env, { to: phone, code });
    }
  } catch (error) {
    await release();
    if (error instanceof KoreaAiTelRateLimitError) {
      return { ok: false, reason: "too_soon", retryAfterSeconds: error.retryAfterSeconds };
    }
    return { ok: false, reason: "delivery_failed" };
  }
  const saved = await env.DB.prepare(`UPDATE phone_verifications SET phone = ?, code_hash = ?, attempts = 0, expires_at = ?,
      change_session = ?, previous_phone = ?, previous_verified = ?
    WHERE user_id = ? AND code_hash IN (?, '') AND sent_at = ? AND EXISTS (${currentUser})`)
    .bind(phone, hash, new Date(expiresAt).toISOString(), change?.session ?? null, user.phone, user.verified,
      userId, previousHash, sentAt, ...currentParams).run();
  if (!saved.meta.changes) return { ok: false, reason: "delivery_failed" };
  return { ok: true, expiresInSeconds: Math.max(0, Math.ceil((expiresAt - now) / 1000)) };
}

export type VerifyOutcome =
  | { ok: true; phone: string; removedPhone?: string }
  | { ok: false; reason: "rate_limited"; retryAfterSeconds?: number }
  | { ok: false; reason: "no_code" | "expired" | "wrong" | "too_many_attempts" | "unavailable" | "phone_conflict"; attemptsLeft?: number };

export async function verifyPhoneCode(env: Env, userId: string, code: string, change?: PhoneChange & { token: string }): Promise<VerifyOutcome> {
  const row = await env.DB.prepare(`SELECT phone, code_hash AS hash, attempts, expires_at AS expiresAt,
    change_session AS session, previous_phone AS previousPhone, previous_verified AS previousVerified FROM phone_verifications WHERE user_id = ?`)
    .bind(userId).first<{ phone: string; hash: string; attempts: number; expiresAt: string; session: string | null; previousPhone: string | null; previousVerified: number | null }>();
  if (!row?.hash || row.hash.startsWith(SENDING_PREFIX)) return { ok: false, reason: "no_code" };
  if (row.session !== (change?.session ?? null) || (change && row.phone !== change.phone)) return { ok: false, reason: "no_code" };
  const isKoreaAiTel = row.hash.startsWith(KAT_PREFIX);
  if (isKoreaAiTel && !usesKoreaAiTel(env)) return { ok: false, reason: "unavailable" };
  // A spent provider challenge still carries the account's local send limits.
  const discardSql = isKoreaAiTel ? "UPDATE phone_verifications SET code_hash = ''" : "DELETE FROM phone_verifications";
  const discard = env.DB.prepare(`${discardSql} WHERE user_id = ? AND phone = ? AND code_hash = ? AND expires_at = ?`)
    .bind(userId, row.phone, row.hash, row.expiresAt);
  const user = await env.DB.prepare('SELECT "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?')
    .bind(userId).first<{ phone: string | null; verified: number | null }>();
  // A code is for the number it was sent to; changing the number cancels it.
  if (!user || (change ? user.phone !== row.previousPhone || user.verified !== row.previousVerified : user.phone !== row.phone)) {
    await discard.run();
    return { ok: false, reason: "no_code" };
  }
  if (Date.parse(row.expiresAt) <= Date.now()) {
    await discard.run();
    return { ok: false, reason: "expired" };
  }
  if (row.attempts >= MAX_ATTEMPTS) {
    return { ok: false, reason: "too_many_attempts" };
  }
  // Count the try before comparing, so a parallel burst cannot get extra guesses.
  const attempt = await env.DB.prepare(`UPDATE phone_verifications SET attempts = attempts + 1
    WHERE user_id = ? AND phone = ? AND code_hash = ? AND expires_at = ? AND attempts < ? RETURNING attempts`)
    .bind(userId, row.phone, row.hash, row.expiresAt, MAX_ATTEMPTS).first<{ attempts: number }>();
  if (!attempt) return { ok: false, reason: "no_code" };
  let result: "verified" | "wrong" | "expired" | "exhausted" = "wrong";
  if (/^[0-9]{6}$/.test(code)) {
    if (isKoreaAiTel) {
      try {
        result = await checkKoreaAiTelVerification(env, row.hash.slice(KAT_PREFIX.length), code);
      } catch (error) {
        await env.DB.prepare(`UPDATE phone_verifications SET attempts = attempts - 1
          WHERE user_id = ? AND phone = ? AND code_hash = ? AND expires_at = ? AND attempts > 0`)
          .bind(userId, row.phone, row.hash, row.expiresAt).run();
        if (error instanceof KoreaAiTelRateLimitError) return { ok: false, reason: "rate_limited", retryAfterSeconds: error.retryAfterSeconds };
        return { ok: false, reason: "unavailable" };
      }
    } else if (sameString(await keyedHash(env, `${userId}:${row.phone}:${code}`), row.hash)) {
      result = "verified";
    }
  }
  if (result !== "verified") {
    if (result === "wrong" && attempt.attempts < MAX_ATTEMPTS) {
      return { ok: false, reason: "wrong", attemptsLeft: MAX_ATTEMPTS - attempt.attempts };
    }
    await discard.run();
    return { ok: false, reason: result === "expired" ? "expired" : "too_many_attempts" };
  }
  // Mark the number and consume its proof together, only if both are still current.
  const now = new Date().toISOString();
  if (change) {
    const [updated] = await env.DB.batch([
      env.DB.prepare(`UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1, "updatedAt" = ?
        WHERE id = ? AND "phoneNumber" IS ? AND "phoneNumberVerified" IS ? AND ${selfEditPredicate}
          AND COALESCE(banned, 0) = 0 AND EXISTS (SELECT 1 FROM "session" WHERE token = ? AND "userId" = ? AND "impersonatedBy" IS NULL)
          AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ? AND satisfied_at IS NULL)
          AND NOT EXISTS (SELECT 1 FROM "user" WHERE "phoneNumber" = ? AND id != ?)
          AND EXISTS (SELECT 1 FROM phone_verifications WHERE user_id = ? AND phone = ? AND code_hash = ?
            AND expires_at = ? AND expires_at > ? AND change_session = ?)`)
        .bind(row.phone, now, userId, row.previousPhone, row.previousVerified, ...selfEditParameters(env, "phoneNumber"), change.token, userId, change.token,
          row.phone, userId, userId, row.phone, row.hash, row.expiresAt, now, change.session),
      // Spend a correct code even when the number is taken or another update won.
      env.DB.prepare(`UPDATE phone_verifications SET code_hash = '' WHERE user_id = ? AND phone = ? AND code_hash = ?
        AND expires_at = ? AND change_session = ?`).bind(userId, row.phone, row.hash, row.expiresAt, change.session),
    ]);
    if (!updated?.meta.changes) {
      const taken = await env.DB.prepare('SELECT 1 FROM "user" WHERE "phoneNumber" = ? AND id != ?').bind(row.phone, userId).first();
      return { ok: false, reason: taken ? "phone_conflict" : "no_code" };
    }
    const removedPhone = row.previousVerified === 1 && row.previousPhone !== row.phone ? row.previousPhone : null;
    return { ok: true, phone: row.phone, ...(removedPhone ? { removedPhone } : {}) };
  }
  const [updated] = await env.DB.batch([
    env.DB.prepare(`UPDATE "user" SET "phoneNumberVerified" = 1, "updatedAt" = ? WHERE id = ? AND "phoneNumber" = ?
      AND COALESCE("phoneNumberVerified", 0) = 0 AND EXISTS (SELECT 1 FROM phone_verifications
        WHERE user_id = ? AND phone = ? AND code_hash = ? AND expires_at = ? AND expires_at > ?)`)
      .bind(now, userId, row.phone, userId, row.phone, row.hash, row.expiresAt, now),
    env.DB.prepare(`DELETE FROM phone_verifications WHERE user_id = ? AND phone = ? AND code_hash = ? AND expires_at = ?
      AND EXISTS (SELECT 1 FROM "user" WHERE id = ? AND "phoneNumber" = ? AND "phoneNumberVerified" = 1)`)
      .bind(userId, row.phone, row.hash, row.expiresAt, userId, row.phone),
  ]);
  if (updated?.meta.changes !== 1) return { ok: false, reason: "no_code" };
  return { ok: true, phone: row.phone };
}
