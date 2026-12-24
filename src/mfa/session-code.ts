/**
 * A one-time code kept with the session that asked for it: sent, tried a few
 * times, used once. It backs the check before a first factor is added, and the
 * answer to a risky sign-in of an account that has no second factor.
 */

import type { Env } from "../env";
import { beginCodeCheck, mfaBucket } from "../security/code-attempts";
import type { OtpChannel } from "./otp-destination";
import { checkOtpChallenge, otpUnavailable, sendOtpWithFallback, type OtpChallenge } from "./otp-senders";

/** What a code is for. It is part of the code's digest, so a code for one never answers the other. */
type Purpose = "gate" | "risk";
type Owner = { token: string; userId: string };

const MAX_ATTEMPTS = 5;

/** Sends a code and keeps its digest. Throws when it cannot be delivered. */
export async function sendSessionCode(env: Env, purpose: Purpose, { token, userId }: Owner, ttlSeconds: number, channel?: OtpChannel): Promise<OtpChallenge> {
  const challenge = await sendOtpWithFallback(env, { userId, binding: `${purpose}:${token}`, ttlSeconds }, channel);
  await env.DB.prepare(
    `INSERT INTO mfa_enroll_gates (session_token, user_id, code_digest, code_attempts, code_expires_at) VALUES (?, ?, ?, 0, ?)
     ON CONFLICT (session_token) DO UPDATE SET code_digest = excluded.code_digest, code_attempts = 0, code_expires_at = excluded.code_expires_at,
       password_at = CASE WHEN mfa_enroll_gates.user_id = excluded.user_id THEN mfa_enroll_gates.password_at ELSE NULL END,
       second_at = CASE WHEN mfa_enroll_gates.user_id = excluded.user_id THEN mfa_enroll_gates.second_at ELSE NULL END,
       user_id = excluded.user_id`,
  ).bind(token, userId, challenge.digest, challenge.expiresAt).run();
  return challenge;
}

/** Uses the code up: the channel it came by, or the answer that refuses it. A "gate" code opens the enrollment gate with it. */
export async function useSessionCode(env: Env, purpose: Purpose, { token, userId }: Owner, code: string): Promise<OtpChannel | Response> {
  const refuse = (error: string, status = 400) => Response.json({ error }, { status, headers: { "Cache-Control": "no-store" } });
  if (!/^[0-9]{6}$/.test(code)) return refuse("6자리 코드를 입력하세요.");
  const check = await beginCodeCheck(env, mfaBucket(userId));
  if (check instanceof Response) return check;
  const now = Date.now();
  const clear = (digest: string) => env.DB.prepare("UPDATE mfa_enroll_gates SET code_digest = NULL, code_expires_at = NULL, code_attempts = 0 WHERE session_token = ? AND code_digest = ?").bind(token, digest).run();
  // Check and count the try in one statement: a parallel burst cannot read
  // the same count and win more than MAX_ATTEMPTS guesses.
  const row = await env.DB.prepare(
    `UPDATE mfa_enroll_gates SET code_attempts = code_attempts + 1
     WHERE session_token = ? AND user_id = ? AND code_digest IS NOT NULL AND code_expires_at > ? AND code_attempts < ?
     RETURNING code_digest AS digest`,
  ).bind(token, userId, now, MAX_ATTEMPTS).first<{ digest: string }>();
  if (!row) {
    await check.cancel();
    const stale = await env.DB.prepare(
      "SELECT user_id AS userId, code_digest AS digest, code_expires_at AS expiresAt, code_attempts AS attempts FROM mfa_enroll_gates WHERE session_token = ?",
    ).bind(token).first<{ userId: string; digest: string | null; expiresAt: number | null; attempts: number }>();
    if (!stale || stale.userId !== userId || !stale.digest || !stale.expiresAt) return refuse("먼저 코드를 받으세요.");
    if (stale.expiresAt > now && stale.attempts < MAX_ATTEMPTS) return refuse("새로 받은 코드를 입력하세요.");
    await clear(stale.digest);
    return stale.expiresAt <= now ? refuse("코드가 만료되었습니다.") : refuse("시도 횟수를 넘었습니다. 코드를 다시 받으세요.", 429);
  }
  let method: Awaited<ReturnType<typeof checkOtpChallenge>>;
  try {
    method = await checkOtpChallenge(env, userId, `${purpose}:${token}`, row.digest, code);
  } catch (error) {
    await check.cancel();
    await env.DB.prepare("UPDATE mfa_enroll_gates SET code_attempts = code_attempts - 1 WHERE session_token = ? AND code_digest = ? AND code_attempts > 0")
      .bind(token, row.digest).run();
    return otpUnavailable(error);
  }
  if (method === "wrong" || method === "exhausted") {
    const locked = await check.wrong({ userId, token });
    if (method === "exhausted") await clear(row.digest);
    return locked ?? (method === "exhausted" ? refuse("새 코드를 요청하세요.", 429) : refuse("코드가 올바르지 않습니다."));
  }
  if (method === "expired") {
    await check.cancel();
    await clear(row.digest);
    return refuse("새 코드를 요청하세요.");
  }
  // Spend the code with the same compare-and-set, so it counts once.
  const spent = await env.DB.prepare(
    `UPDATE mfa_enroll_gates SET ${purpose === "gate" ? "second_at = ?1, " : ""}code_digest = NULL, code_expires_at = NULL, code_attempts = 0
     WHERE session_token = ?2 AND user_id = ?3 AND code_digest = ?4 AND code_expires_at > ?1`,
  ).bind(Date.now(), token, userId, row.digest).run();
  if (spent.meta.changes !== 1) {
    await check.cancel();
    return refuse("먼저 코드를 받으세요.");
  }
  await check.success();
  return method;
}
