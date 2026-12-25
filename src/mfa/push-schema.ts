import type { Env } from "../env";
import { KIND_SQL, USABLE_SQL } from "./device-kind";

export async function ensurePushMfaSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_push_devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, label TEXT NOT NULL, public_key_jwk TEXT NOT NULL, key_thumbprint TEXT NOT NULL UNIQUE, push_endpoint TEXT, created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_push_challenges (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_token TEXT NOT NULL, correct_number INTEGER NOT NULL, options_json TEXT NOT NULL, challenge_nonce TEXT NOT NULL, context_label TEXT NOT NULL DEFAULT '', status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')), approved_device_id TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, decided_at TEXT)`),
  ]);
}

/** The in-app notice for someone whose approval devices are all computers, which approve nothing any more. */
export const COMPUTER_DEVICES_NOTICE = {
  kind: "approval_device_computer",
  title: "컴퓨터로는 더 이상 로그인을 승인할 수 없어요",
  body: "로그인 승인은 이제 휴대폰이나 태블릿에서만 할 수 있어요. 컴퓨터에서 WorkPass 보안 > 승인 기기를 열고 등록을 시작하세요.",
  link: "/security?view=push",
} as const;

/**
 * Tells, once, each person whose approval devices are all computers (enrolled before only phones and tablets
 * approved) that they no longer approve, and how to register a phone. In the app only: nobody loses a second factor
 * by it, since an approval device never counted as one (src/mfa/device-kind.ts).
 */
export async function tellComputerOnlyOwners(env: Env, now = new Date()): Promise<number> {
  const result = await env.DB.prepare(`INSERT INTO user_notifications (id, user_id, kind, title, body, link, created_at)
    SELECT lower(hex(randomblob(16))), owners.user_id, ?, ?, ?, ?, ? FROM (
      SELECT DISTINCT user_id FROM mfa_push_devices WHERE revoked_at IS NULL AND ${KIND_SQL} = 'computer'
        AND user_id NOT IN (SELECT user_id FROM mfa_push_devices WHERE revoked_at IS NULL AND ${USABLE_SQL})
        AND user_id NOT IN (SELECT user_id FROM user_notifications WHERE kind = ?)
      LIMIT 500
    ) AS owners`)
    .bind(COMPUTER_DEVICES_NOTICE.kind, COMPUTER_DEVICES_NOTICE.title, COMPUTER_DEVICES_NOTICE.body, COMPUTER_DEVICES_NOTICE.link, now.toISOString(), COMPUTER_DEVICES_NOTICE.kind).run();
  return result.meta?.changes ?? 0;
}

export async function cleanupPushChallenges(env: Env, now = new Date()): Promise<void> {
  const cutoff = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare("DELETE FROM mfa_push_challenges WHERE (decided_at IS NOT NULL AND decided_at < ?) OR (expires_at < ? AND status IN ('pending', 'expired'))").bind(cutoff, cutoff).run();
  // A device revoked by a release that did not know of notifications kept its subscription; none is ever sent to.
  await env.DB.prepare("UPDATE mfa_push_devices SET push_endpoint = NULL, push_p256dh = NULL, push_auth = NULL, push_saved_at = NULL WHERE revoked_at IS NOT NULL AND push_endpoint IS NOT NULL").run();
  await tellComputerOnlyOwners(env, now).catch((error: unknown) => console.error("approval device notice failed", error instanceof Error ? error.name : "UnknownError"));
}

export async function cleanupPushPairings(env: Env, now = Date.now()): Promise<void> {
  // Keep terminal status briefly for the two pollers, then remove the pairing and all of its bindings.
  await env.DB.batch([
    env.DB.prepare(`UPDATE mfa_push_pairings SET state = 'expired', key_hash = NULL, code = NULL
      WHERE state IN ('waiting_phone', 'install', 'position', 'ready', 'reading', 'verified')
      AND (expires_at <= ? OR finish_expires_at <= ?)`).bind(now, now),
    env.DB.prepare(`UPDATE mfa_push_pairings SET code = NULL WHERE state = 'reading' AND round_expires_at <= ? AND code IS NOT NULL`).bind(now),
    env.DB.prepare("DELETE FROM mfa_push_pairings WHERE expires_at < ?").bind(now - 30 * 60_000),
  ]);
}
