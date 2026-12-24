/**
 * Where a one-time code may be sent, and the check in front of sending it.
 *
 * The person first names the destination: the last four digits of the phone
 * number, or the account's email address. Whoever only got hold of a password
 * can then neither make somebody's phone ring nor learn the number from the
 * screen, which says what to enter and never shows any of it.
 */

import type { Env } from "../env";
import { otpEmailAvailable } from "../mail/send";
import { consumeBudget } from "../security/rate-budget";
import { constantTimeTokenMatches } from "../security/tokens";
import { smsOtpAvailable } from "../sms/verification";
import { sessionOpenedByCode } from "./second-factor";

export type OtpChannel = "sms" | "email";

/** Carries the checked channel to the sender (src/auth/config.ts). Only the server sets it: a caller's own is dropped. */
export const OTP_CHANNEL_HEADER = "x-workpass-otp-channel";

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

/** The channel a code may go to now, or the answer that refuses it. */
export async function confirmOtpDestination(env: Env, userId: string, body: unknown, sessionToken?: string): Promise<OtpChannel | Response> {
  const { channel, confirm } = (body ?? {}) as { channel?: unknown; confirm?: unknown };
  if ((channel !== "sms" && channel !== "email") || typeof confirm !== "string" || confirm.length > 320) {
    return Response.json({ error: "코드를 받을 곳을 먼저 확인해 주세요.", code: "destination_required" }, { status: 400 });
  }
  if (sessionToken && await sessionOpenedByCode(env, sessionToken)) {
    return Response.json({ error: "코드로 로그인했으니 다른 방법으로 확인해 주세요.", code: "same_factor" }, { status: 403 });
  }
  // Counted before comparing: four digits must not be found by trying.
  const budget = await consumeBudget(env, `otp_destination:${userId}`, CONFIRMS_PER_HOUR, HOUR_MS);
  if (!budget) return Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 });
  if (!budget.allowed) {
    return Response.json({ error: "시도가 너무 많아요. 잠시 후 다시 시도하세요." }, { status: 429, headers: { "Retry-After": String(budget.retryAfter) } });
  }
  const to = (await destinations(env, userId))[channel];
  const typed = channel === "sms" ? confirm.replace(/[\s-]/g, "") : confirm.trim().toLowerCase();
  const expected = channel === "sms" ? to?.replace(/\D/g, "").slice(-4) : to?.toLowerCase();
  if (!expected || !constantTimeTokenMatches(typed, expected)) {
    return Response.json({
      error: channel === "sms" ? "등록된 번호의 뒷자리와 맞지 않아요." : "이 계정의 이메일과 맞지 않아요.",
      code: "destination_mismatch",
    }, { status: 400 });
  }
  // The sender only reports a failed delivery to the log, so what is known beforehand is said here.
  if (!deliverable(env, channel)) {
    return Response.json({ error: "지금은 코드를 보낼 수 없어요. 다른 방법으로 확인해 주세요.", code: "delivery_unavailable" }, { status: 409 });
  }
  return channel;
}
