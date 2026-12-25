/**
 * Signing in with a code sent by email or text message instead of a password.
 *
 * Off unless an administrator turns it on (`login.allow_email_code`,
 * `login.allow_sms_code`). A code is no stronger than a password, so a WorkPass
 * policy that no longer accepts passwords gains no codes either.
 *
 * Nothing here may tell whether an address has an account: asking for a code by
 * email is answered the same for everyone, the lookup and the delivery happen
 * after the answer, and a wrong, used, expired or never sent code is one and the
 * same no. A text first needs the last four digits of the phone: an address
 * without an account is told they are wrong, like any other wrong digits.
 */

import type { Env } from "../env";
import { mailSender } from "../mail/provider";
import { signInCodeMail } from "../mail/messages";
import { deliverMessage } from "../mail/send";
import { deliverable, type OtpChannel } from "../mfa/otp-destination";
import { sendSmsCode } from "../mfa/otp-senders";
import { consumeBudget, type BudgetResult } from "../security/rate-budget";
import { constantTimeTokenMatches } from "../security/tokens";
import { checkKoreaAiTelVerification, createKoreaAiTelVerification } from "../sms/koreaaitel";
import { usesKoreaAiTel } from "../sms/verification";

export const LOGIN_CODE_TTL_MS = 3 * 60 * 1000;
export const LOGIN_CODE_TRIES = 5;
export const LOGIN_CODES_PER_HOUR = 10;
export const LOGIN_CODES_PER_DAY = 20;
/** Per address of the caller: an office behind one address must still get in, a script must not mail everybody. */
const SENDS_PER_IP_HOUR = 100;
const HOUR_MS = 60 * 60 * 1000;
/** Marks a code the text-message service made and checks itself; its id and the number it went to follow. */
const KAT_PREFIX = "kat:";
/** A refusal of such a code takes at least this long, so that asking the service does not show in the time. */
export const KAT_REFUSAL_MS = 1500;

/** The channels a sign-in code may use here now. The same for every account. */
export function loginCodeChannels(env: Env): OtpChannel[] {
  const allowed: Record<OtpChannel, boolean> = { sms: env.LOGIN_ALLOW_SMS_CODE === "on", email: env.LOGIN_ALLOW_EMAIL_CODE === "on" };
  return (["sms", "email"] as const).filter((channel) => allowed[channel] && deliverable(env, channel));
}

async function keyed(env: Env, label: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(label))), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** A counter key for what somebody typed; the address itself is not kept. */
export const identifierKey = (env: Env, purpose: string, identifier: string): Promise<string> =>
  keyed(env, `${purpose}:${identifier}`).then((digest) => `${purpose}:${digest}`);

function sixDigits(): string {
  // 4,294,000,000 is the largest multiple of a million that fits: below it every code is equally likely.
  for (;;) {
    const [value] = crypto.getRandomValues(new Uint32Array(1));
    if (value! < 4_294_000_000) return String(value! % 1_000_000).padStart(6, "0");
  }
}

type Account = { id: string; email: string; phone: string | null };

/** The account a code may be sent to, and may open. Unreadable state counts as none. */
async function eligible(env: Env, identifier: string, channel: OtpChannel): Promise<Account | null> {
  const row = await env.DB.prepare(
    `SELECT u.id AS id, u.email AS email, CASE WHEN u."phoneNumberVerified" = 1 THEN u."phoneNumber" END AS phone,
       COALESCE(u.banned, 0) AS banned,
       EXISTS (SELECT 1 FROM account_lockdowns l WHERE l.user_id = u.id AND l.lifted_at IS NULL) AS locked,
       EXISTS (SELECT 1 FROM unconfirmed_email_changes c WHERE c.user_id = u.id) AS unconfirmed
     FROM "user" u WHERE lower(u.email) = ? LIMIT 1`,
  ).bind(identifier).first<Account & { banned: number; locked: number; unconfirmed: number }>();
  // An address a provisioning system wrote and nobody confirmed does not prove who reads its mail.
  if (!row || row.banned || row.locked || row.unconfirmed) return null;
  return channel === "sms" && !row.phone ? null : row;
}

async function sendMail(env: Env, account: Account, code: string): Promise<void> {
  await deliverMessage(env, {
    to: account.email,
    ...signInCodeMail(env, code, LOGIN_CODE_TTL_MS / 60_000),
    from: mailSender(env, env.MFA_OTP_EMAIL_FROM).address,
  }, { purpose: "Sign-in code", webhookUrl: env.MFA_OTP_EMAIL_WEBHOOK_URL, webhookPayload: { to: account.email, userId: account.id, otp: code } });
}

/** Counts one request, before anything is looked up. Null when the count cannot be kept: nothing is sent then. */
export async function loginCodeBudget(env: Env, identifier: string, ip: string): Promise<BudgetResult | null> {
  const key = await identifierKey(env, "login_code", identifier);
  for (const [name, limit, window] of [
    [`login_code_ip:${ip}`, SENDS_PER_IP_HOUR, HOUR_MS],
    [`${key}:hour`, LOGIN_CODES_PER_HOUR, HOUR_MS],
    [`${key}:day`, LOGIN_CODES_PER_DAY, 24 * HOUR_MS],
  ] as const) {
    const budget = await consumeBudget(env, name, limit, window);
    if (!budget?.allowed) return budget;
  }
  return { allowed: true, count: 0, retryAfter: 0 };
}

/** Whether these are the last digits of the phone a text would go to. `userId` is for the audit log only. */
export async function matchLoginPhone(env: Env, identifier: string, last4: string): Promise<{ matches: boolean; userId: string | null }> {
  const account = await eligible(env, identifier, "sms");
  const digits = account?.phone?.replace(/\D/g, "").slice(-4) ?? "----";
  return { matches: constantTimeTokenMatches(last4, digits), userId: account?.id ?? null };
}

/**
 * Looks the account up and sends the code, for the person who already has their
 * answer. Returns the account it concerns, for the audit log only.
 */
export async function deliverLoginCode(env: Env, input: { id: string; identifier: string; channel: OtpChannel; last4?: string }): Promise<{ userId: string | null; sent: boolean }> {
  const account = await eligible(env, input.identifier, input.channel);
  if (!account) return { userId: null, sent: false };
  if (input.channel === "sms" && !constantTimeTokenMatches(input.last4 ?? "", account.phone!.replace(/\D/g, "").slice(-4))) {
    return { userId: account.id, sent: false };
  }
  const deadline = Date.now() + LOGIN_CODE_TTL_MS;
  const keep = (hash: string, expiresAt: number) =>
    env.DB.prepare(`INSERT INTO login_codes (id, user_id, channel, code_hash, attempts, expires_at)
      SELECT ?, id, ?, ?, 0, ? FROM "user" WHERE id = ? AND email = ?
        AND (? = 'email' OR ("phoneNumber" = ? AND "phoneNumberVerified" = 1))
        AND NOT EXISTS (SELECT 1 FROM unconfirmed_email_changes WHERE user_id = "user".id)`)
      .bind(input.id, input.channel, hash, new Date(expiresAt).toISOString(), account.id, account.email, input.channel, account.phone).run();
  if (input.channel === "sms" && usesKoreaAiTel(env)) {
    const sent = await createKoreaAiTelVerification(env, account.phone!, LOGIN_CODE_TTL_MS / 1000);
    const kept = await keep(`${KAT_PREFIX}${sent.verificationId}:${await keyed(env, `login-code-phone:${input.id}:${account.phone}`)}`, Math.min(sent.expiresAt, deadline));
    return { userId: account.id, sent: kept.meta.changes === 1 };
  }
  const code = sixDigits();
  if ((await keep(await keyed(env, `login-code:${input.id}:${code}`), deadline)).meta.changes !== 1) return { userId: account.id, sent: false };
  if (input.channel === "sms") await sendSmsCode(env, { to: account.phone!, code });
  else await sendMail(env, account, code);
  return { userId: account.id, sent: true };
}

type Redeemed = { ok: boolean; userId: string | null };

/** Uses a code up. `userId` is the account it opened, or the one a wrong try was aimed at. */
export async function redeemLoginCode(env: Env, input: { id: string; identifier: string; channel: OtpChannel; code: string }): Promise<Redeemed> {
  const started = Date.now();
  const result = await redeem(env, input);
  if (!result.ok && input.channel === "sms" && usesKoreaAiTel(env)) {
    await new Promise((resolve) => setTimeout(resolve, KAT_REFUSAL_MS - (Date.now() - started)));
  }
  return result;
}

/** Whether the service accepts the code. Its number must still be the account's: `phone` is read now. */
async function acceptedByService(env: Env, id: string, stored: string, phone: string | null | undefined, code: string): Promise<boolean> {
  const [verificationId = "", number = ""] = stored.slice(KAT_PREFIX.length).split(":");
  if (!phone || !usesKoreaAiTel(env) || !constantTimeTokenMatches(await keyed(env, `login-code-phone:${id}:${phone}`), number)) return false;
  try {
    return await checkKoreaAiTelVerification(env, verificationId, code) === "verified";
  } catch (error) {
    // Only the log may know: any difference in the answer would say the account exists.
    console.error("Sign-in code was not checked", error instanceof Error ? error.message : "unknown error");
    return false;
  }
}

async function redeem(env: Env, input: { id: string; identifier: string; channel: OtpChannel; code: string }): Promise<Redeemed> {
  // Counted before comparing, so that tries sent at the same time all count.
  const row = await env.DB.prepare(
    "UPDATE login_codes SET attempts = attempts + 1 WHERE id = ? AND channel = ? AND attempts < ? AND expires_at > ? RETURNING user_id, code_hash",
  ).bind(input.id, input.channel, LOGIN_CODE_TRIES, new Date().toISOString()).first<{ user_id: string; code_hash: string }>();
  const expected = await keyed(env, `login-code:${input.id}:${input.code}`);
  if (!row) return { ok: false, userId: null };
  const right = row.code_hash.startsWith(KAT_PREFIX)
    ? await acceptedByService(env, input.id, row.code_hash, (await eligible(env, input.identifier, input.channel))?.phone, input.code)
    : constantTimeTokenMatches(expected, row.code_hash);
  if (!right) return { ok: false, userId: row.user_id };
  const used = await env.DB.prepare("DELETE FROM login_codes WHERE id = ?").bind(input.id).run();
  // The account may have been locked, or its address changed, since the code went out.
  const account = await eligible(env, input.identifier, input.channel);
  return { ok: used.meta.changes === 1 && account?.id === row.user_id, userId: row.user_id };
}

export async function cleanupLoginCodes(env: Env, now: Date): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM login_codes WHERE expires_at <= ?").bind(now.toISOString()),
    env.DB.prepare("DELETE FROM code_verification_attempts WHERE expires_at <= ?").bind(now.getTime()),
    env.DB.prepare('DELETE FROM session_first_factors WHERE session_token NOT IN (SELECT token FROM "session")'),
  ]);
}
