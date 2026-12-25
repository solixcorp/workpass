import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { revokeBoundSession } from "./session-geo-binding";
import { getStepUpChallenge } from "./step-up";

export const CODE_FAILURE_LIMIT = 5;
export const CODE_LOCK_MS = 15 * 60_000;
const RESERVATION_MS = 60_000;

// Public sign-in uses a keyed identifier, even for unknown accounts. Only a
// proven first factor can spend the account's MFA allowance or end its session.
export const mfaBucket = (userId: string) => `mfa:${userId}`;
export const phoneBucket = (userId: string) => `phone:${userId}`;

type ChallengeOwner = { userId: string } & ({ token: string } | { endPending: () => Promise<void> });

function denied(seconds: number, ended = false): Response {
  const message = ended
    ? `인증 코드를 ${CODE_FAILURE_LIMIT}번 잘못 입력해 로그인이 종료됐어요. ${Math.ceil(seconds / 60)}분 뒤 다시 로그인하세요.`
    : `인증 코드 확인이 잠시 제한됐어요. ${Math.ceil(seconds / 60)}분 뒤 다시 시도하세요.`;
  return Response.json({
    error: message, message, code: ended ? "challenge_terminated" : "code_locked",
    reason: "too_many_attempts", retryAfterSeconds: seconds,
  }, { status: 429, headers: { "Cache-Control": "no-store", "Retry-After": String(seconds) } });
}

/** Sends must respect a lock too. A blocked request never extends it. */
export async function codeLock(env: Env, bucket: string): Promise<Response | null> {
  const now = Date.now();
  const row = await env.DB.prepare(`SELECT MIN(expires_at) AS until FROM code_verification_attempts
    WHERE bucket = ? AND expires_at > ? HAVING COUNT(*) >= ?`)
    .bind(bucket, now, CODE_FAILURE_LIMIT).first<{ until: number }>();
  return row ? denied(Math.max(1, Math.ceil((row.until - now) / 1000))) : null;
}

export async function clearCodeFailures(env: Env, bucket: string): Promise<void> {
  await env.DB.prepare("DELETE FROM code_verification_attempts WHERE bucket = ? AND failed = 1").bind(bucket).run();
}

/** Reserve before comparing, including across isolates, channels, resends and sessions.
 * A successful answer clears completed failures, never another in-flight check.
 * A provider error or an absent challenge releases only this reservation.
 */
export async function beginCodeCheck(env: Env, bucket: string) {
  const id = crypto.randomUUID();
  const now = Date.now();
  const reserved = await env.DB.prepare(`INSERT INTO code_verification_attempts (id, bucket, expires_at)
    SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM code_verification_attempts WHERE bucket = ? AND expires_at > ?) < ?`)
    .bind(id, bucket, now + RESERVATION_MS, bucket, now, CODE_FAILURE_LIMIT).run();
  if (reserved.meta.changes !== 1) return (await codeLock(env, bucket)) ?? denied(1);

  return {
    remaining: CODE_FAILURE_LIMIT,
    async cancel() {
      await env.DB.prepare("DELETE FROM code_verification_attempts WHERE id = ?").bind(id).run();
    },
    async success() {
      // A late provider response must not clear a newer lock after the slot has expired.
      await env.DB.prepare(`DELETE FROM code_verification_attempts WHERE bucket = ? AND (failed = 1 OR id = ?)
        AND EXISTS (SELECT 1 FROM code_verification_attempts WHERE id = ? AND failed = 0 AND expires_at > ?)`)
        .bind(bucket, id, id, Date.now()).run();
    },
    async wrong(owner?: ChallengeOwner, codeUserId?: string | null): Promise<Response | null> {
      const at = Date.now();
      // Expire the streak together, 15 minutes after its last wrong answer.
      const result = await env.DB.prepare(`UPDATE code_verification_attempts SET failed = 1, expires_at = ?
        WHERE bucket = ? AND expires_at > ? AND (id = ? OR failed = 1)
        AND EXISTS (SELECT 1 FROM code_verification_attempts WHERE id = ? AND failed = 0 AND expires_at > ?)`)
        .bind(at + CODE_LOCK_MS, bucket, at, id, id, at).run();
      if (!result.meta.changes) return codeLock(env, bucket);
      this.remaining = Math.max(0, CODE_FAILURE_LIMIT - result.meta.changes);
      if (this.remaining > 0) return null;
      // Public sign-in can identify the owner only when a real code was issued.
      const userId = codeUserId ?? /^(?:mfa|phone):(.+)$/.exec(bucket)?.[1];
      if (userId) await insertAuditEvent(env, {
        id: crypto.randomUUID(), actor_user_id: null, target_user_id: userId,
        event_type: "authentication.code_locked", outcome: "failure", request_path: "/api/security/code-verification",
      }).catch((error: unknown) => console.error("code lock audit failed", error instanceof Error ? error.name : "UnknownError"));
      if (owner && bucket === mfaBucket(owner.userId)) {
        if ("endPending" in owner) await owner.endPending();
        else if ((await getStepUpChallenge(env, owner.token, true)).state === "pending") {
          await revokeBoundSession(env, owner.token, owner.userId);
        } else return denied(CODE_LOCK_MS / 1000);
        return denied(CODE_LOCK_MS / 1000, true);
      }
      return denied(CODE_LOCK_MS / 1000);
    },
  };
}
