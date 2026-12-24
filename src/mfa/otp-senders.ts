/**
 * OTP email delivery for the two-factor OTP method. Pluggable by design:
 * - MFA_OTP_EMAIL_WEBHOOK_URL: dev/mock receiver that records the code (used by
 *   the headless MFA smoke).
 * - The selected mail provider (MAIL_PROVIDER; legacy Resend-only deployments
 *   stay on Resend) delivers production messages; the sender address comes
 *   from MFA_OTP_EMAIL_FROM with the generic MAIL_FROM default.
 * With neither configured the delivery throws and the caller fails closed —
 * the second factor is never silently "sent" into nothing.
 */

import type { Env } from "../env";
import { mailSender } from "../mail/provider";
import { deliverMessage } from "../mail/send";
import { reportRequestFailure } from "../audit/request-context";
import { sendSms } from "../sms/provider";
import { checkKoreaAiTelVerification, createKoreaAiTelVerification, KoreaAiTelRateLimitError } from "../sms/koreaaitel";
import { smsOtpAvailable, usesKoreaAiTel } from "../sms/verification";
import { constantTimeTokenMatches } from "../security/tokens";
import type { OtpChannel } from "./otp-destination";
import { organizationName } from "../settings/registry";
import { rememberOtpChannel } from "./otp-channel";

export interface OtpDelivery {
  to: string;
  userId: string;
  otp: string;
}

export async function sendOtpEmail(env: Env, delivery: OtpDelivery): Promise<void> {
  await deliverMessage(env, {
    to: delivery.to,
    subject: `[${organizationName(env)}] 인증 코드 ${delivery.otp}`,
    text: [
      `인증 코드: ${delivery.otp}`, "",
      "WorkPass 화면에 몇 분 안에 입력하세요. 한 번만 쓸 수 있어요.", "",
      "요청하지 않으셨다면 이 메일을 무시하고, 코드를 누구에게도 알려 주지 마세요.",
    ].join("\n"),
    from: mailSender(env, env.MFA_OTP_EMAIL_FROM).address,
  }, {
    purpose: "OTP",
    // Keep the pre-provider webhook contract: the receiver records the raw
    // code (and the user it belongs to) directly, not only the message text.
    webhookUrl: env.MFA_OTP_EMAIL_WEBHOOK_URL,
    webhookPayload: { to: delivery.to, userId: delivery.userId, otp: delivery.otp },
  });
}

/**
 * SMS delivery for the phone-number OTP, through the provider an administrator
 * chose (or a legacy webhook). Fail-closed when unconfigured.
 */
export async function sendSmsCode(env: Env, delivery: { to: string; code: string }): Promise<void> {
  if (usesKoreaAiTel(env) || !smsOtpAvailable(env)) throw new Error("Local SMS codes are disabled");
  await sendSms(env, { to: delivery.to, code: delivery.code, text: `[${organizationName(env)}] 인증 코드: ${delivery.code}` });
}

export interface OtpChallenge { digest: string; expiresAt: number; method: OtpChannel }

async function destination(env: Env, userId: string) {
  const user = await env.DB.prepare(
    'SELECT email, CASE WHEN "phoneNumberVerified" = 1 THEN "phoneNumber" END AS phone FROM "user" WHERE id = ?',
  ).bind(userId).first<{ email: string; phone: string | null }>();
  if (!user) throw new Error("OTP account is unavailable");
  return user;
}

async function digest(env: Env, ...parts: string[]): Promise<string> {
  const utf8 = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", utf8.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, utf8.encode(JSON.stringify(["mfa-otp-v1", ...parts])));
  return btoa(String.fromCharCode(...new Uint8Array(signature)));
}

function localCode(): string {
  const random = new Uint32Array(1);
  do { crypto.getRandomValues(random); } while (random[0]! >= 4_294_000_000);
  return String(random[0]! % 1_000_000).padStart(6, "0");
}

/** Marks a code that went to the email address because it was chosen, for an account that may also have a phone. */
const CHOSEN_EMAIL = "mail.";

/**
 * Without a chosen channel only an account without a verified phone uses email.
 * A channel the person chose and confirmed is the only one used. A failed SMS
 * stays failed.
 */
export async function sendOtpWithFallback(
  env: Env, delivery: { userId: string; binding: string; ttlSeconds: number; otp?: string },
  channel?: OtpChannel,
): Promise<OtpChallenge> {
  const { userId, binding, ttlSeconds } = delivery;
  const { phone: verifiedPhone, email } = await destination(env, userId);
  if (channel === "sms" && !verifiedPhone) throw new Error("The account has no verified phone number");
  const phone = channel === "email" ? null : verifiedPhone;
  const deadline = Date.now() + ttlSeconds * 1000;
  if (phone && usesKoreaAiTel(env)) {
    const remote = await createKoreaAiTelVerification(env, phone, ttlSeconds);
    const expiresAt = Math.min(remote.expiresAt, deadline);
    // Better Auth appends a colon-delimited attempt count to this field.
    const ref = `kat.${remote.verificationId}.${expiresAt}`;
    return { digest: `${ref}.${await digest(env, userId, binding, phone, ref)}`, expiresAt, method: "sms" };
  }
  const otp = delivery.otp ?? localCode();
  const method = phone ? "sms" : "email";
  if (phone) await sendSmsCode(env, { to: phone, code: otp });
  else await sendOtpEmail(env, { to: email, userId, otp });
  await rememberOtpChannel(env, userId, otp, method);
  const mark = channel === "email" ? CHOSEN_EMAIL : "";
  return { digest: mark + await digest(env, userId, binding, mark + method, phone || email, otp), expiresAt: deadline, method };
}

export async function checkOtpChallenge(
  env: Env, userId: string, binding: string, stored: string, code: string,
): Promise<OtpChannel | "wrong" | "expired" | "exhausted"> {
  if (!/^\d{6}$/.test(code)) return "wrong";
  const { phone, email } = await destination(env, userId);
  if (stored.startsWith("kat.")) {
    const [, id, expiry, mac] = stored.split(".");
    if (!usesKoreaAiTel(env) || !phone || !id || !mac || !(Number(expiry) > Date.now())) return "expired";
    const ref = `kat.${id}.${expiry}`;
    if (!constantTimeTokenMatches(stored, `${ref}.${await digest(env, userId, binding, phone, ref)}`)) return "expired";
    const result = await checkKoreaAiTelVerification(env, id, code);
    if (result !== "verified") return result;
    // The number can be removed while the provider request is in flight.
    if (Number(expiry) <= Date.now() || (await destination(env, userId)).phone !== phone) return "expired";
    return "sms";
  }
  if (stored.startsWith(CHOSEN_EMAIL)) {
    const expected = CHOSEN_EMAIL + await digest(env, userId, binding, `${CHOSEN_EMAIL}email`, email, code);
    return constantTimeTokenMatches(stored, expected) ? "email" : "wrong";
  }
  if (phone && usesKoreaAiTel(env)) return "expired";
  const method = phone ? "sms" : "email";
  return constantTimeTokenMatches(stored, await digest(env, userId, binding, method, phone || email, code)) ? method : "wrong";
}

export function otpUnavailable(error: unknown): Response {
  reportRequestFailure(error, "mfa_delivery_failed");
  if (error instanceof KoreaAiTelRateLimitError) {
    const wait = error.retryAfterSeconds;
    return Response.json({ error: wait === undefined ? "잠시 후 다시 요청하세요." : `${wait}초 뒤에 다시 요청하세요.` }, { status: 429, headers: error.headers });
  }
  return Response.json({ error: "인증 코드 요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요." }, { status: 503 });
}
