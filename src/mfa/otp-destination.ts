/**
 * Where a one-time code may be sent, and the check in front of sending it.
 *
 * The person first names the destination: the last four digits of the phone
 * number, or the account's email address. The second-factor SMS screen may show
 * the last two digits after sign-in proof. That leaves 100 possible endings:
 * someone who knows only the hint has up to a 10% chance with ten distinct
 * guesses per hour if the remaining digits are uniformly distributed.
 */

import type { Env } from "../env";
import { otpEmailAvailable } from "../mail/send";
import { consumeBudget, resetBudget } from "../security/rate-budget";
import { revokeBoundSession } from "../security/session-geo-binding";
import { constantTimeTokenMatches } from "../security/tokens";
import { smsOtpAvailable } from "../sms/verification";
import { hashSessionToken } from "../users/login-history";
import { sessionOpenedByCode } from "./second-factor";

export type OtpChannel = "sms" | "email";

/** Carries the checked channel to the sender (src/auth/config.ts). Only the server sets it: a caller's own is dropped. */
export const OTP_CHANNEL_HEADER = "x-workpass-otp-channel";

/** Wrong digits, or a wrong address, in one sign-in: at the third it starts from the beginning. */
export const LAST4_TRIES = 3;
export const TOO_MANY_LAST4 = "세 번 틀려서 로그인을 처음부터 다시 시작해요.";
const left = (missed: number) => ` ${LAST4_TRIES - missed}번 더 틀리면 처음으로 돌아가요.`;
export const last4Missed = (missed: number): string => `번호가 맞지 않아요.${left(missed)}`;

const CONFIRMS_PER_HOUR = 10;
const HOUR_MS = 60 * 60 * 1000;

type Destinations = { sms: string | null; email: string | null };

async function destinations(env: Env, userId: string): Promise<Destinations> {
  const row = await env.DB.prepare('SELECT email, "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?')
    .bind(userId).first<{ email: string | null; phone: string | null; verified: number | boolean | null }>();
  return { sms: row?.phone && row.verified ? row.phone : null, email: row?.email || null };
}

export const deliverable = (env: Env, channel: OtpChannel) =>
  channel === "sms" ? smsOtpAvailable(env) : otpEmailAvailable(env);

/** The channels a code can really reach the account by now. Throws when the account cannot be read. */
export async function reachableChannels(env: Env, userId: string): Promise<OtpChannel[]> {
  const to = await destinations(env, userId);
  return (["sms", "email"] as const).filter((channel) => to[channel] && deliverable(env, channel));
}

/** The channels to offer. The email address stays offered even while mail is not set up: asking for a code then says so. */
export async function otpChannels(env: Env, userId: string): Promise<OtpChannel[]> {
  const usable = await reachableChannels(env, userId).catch((): OtpChannel[] => []);
  return usable.length > 0 ? usable : ["email"];
}

/** The SMS hint for a second-factor screen, bound to the acting account and live session. */
export async function otpPhoneHint(env: Env, userId: string, sessionToken: string): Promise<string | undefined> {
  if (!sessionToken || sessionToken.length > 512) return;
  const now = new Date();
  const row = await env.DB.prepare(`SELECT u."phoneNumber" AS phone FROM "user" u
    JOIN "session" s ON s."userId" = u.id
    WHERE u.id = ? AND u."phoneNumberVerified" = 1 AND s.token = ?
      AND s."impersonatedBy" IS NULL
      AND CASE WHEN typeof(s."expiresAt") IN ('integer', 'real') THEN s."expiresAt" > ? ELSE s."expiresAt" > ? END
      AND NOT EXISTS (SELECT 1 FROM session_first_factors WHERE session_token = s.token)`)
    .bind(userId, sessionToken, now.getTime(), now.toISOString()).first<{ phone: string | null }>().catch(() => null);
  const digits = row?.phone?.replace(/\D/g, "");
  if (digits && digits.length >= 4) return digits.slice(-2);
}

/** The channel a code may go to now, or the answer that refuses it. The third miss ends the session. */
export async function confirmOtpDestination(env: Env, userId: string, body: unknown, sessionToken?: string): Promise<OtpChannel | Response> {
  const { channel, confirm } = (body ?? {}) as { channel?: unknown; confirm?: unknown };
  if ((channel !== "sms" && channel !== "email") || typeof confirm !== "string" || confirm.length > 320) {
    return Response.json({ error: "코드를 받을 곳을 먼저 확인해 주세요.", code: "destination_required" }, { status: 400 });
  }
  if (sessionToken && await sessionOpenedByCode(env, sessionToken)) {
    return Response.json({ error: "코드로 로그인했으니 다른 방법으로 확인해 주세요.", code: "same_factor" }, { status: 403 });
  }
  // Count both matches and misses against the same budget before comparing.
  const budget = await consumeBudget(env, `otp_destination:${userId}`, CONFIRMS_PER_HOUR, HOUR_MS);
  if (!budget) return Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 });
  if (!budget.allowed) {
    return Response.json({ error: "시도가 너무 많아요. 잠시 후 다시 시도하세요." }, { status: 429, headers: { "Retry-After": String(budget.retryAfter) } });
  }
  // Each channel counts for itself: the right email address does not give new guesses at the phone's digits.
  const misses = sessionToken ? `otp_destination_miss:${channel}:${await hashSessionToken(sessionToken)}` : null;
  // Counted before comparing, so that guesses sent at the same time all count.
  const tries = misses ? await consumeBudget(env, misses, LAST4_TRIES, HOUR_MS) : null;
  if (misses && !tries) return Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 });
  const to = (await destinations(env, userId))[channel];
  const typed = channel === "sms" ? confirm.replace(/[\s-]/g, "") : confirm.trim().toLowerCase();
  const expected = channel === "sms" ? to?.replace(/\D/g, "").slice(-4) : to?.toLowerCase();
  const matches = Boolean(expected) && constantTimeTokenMatches(typed, expected!);
  if (tries && sessionToken && (!tries.allowed || (!matches && tries.count >= LAST4_TRIES))) {
    await revokeBoundSession(env, sessionToken, userId);
    return Response.json({ error: TOO_MANY_LAST4, code: "too_many_misses" }, { status: 401 });
  }
  if (!matches) {
    return Response.json({
      error: `${channel === "email" ? "이메일이" : "번호가"} 맞지 않아요.${tries ? left(tries.count) : ""}`,
      code: "destination_mismatch",
    }, { status: 400 });
  }
  if (misses) await resetBudget(env, misses);
  // The sender only reports a failed delivery to the log, so what is known beforehand is said here.
  if (!deliverable(env, channel)) {
    return Response.json({ error: "지금은 코드를 보낼 수 없어요. 다른 방법으로 확인해 주세요.", code: "delivery_unavailable" }, { status: 409 });
  }
  return channel;
}
