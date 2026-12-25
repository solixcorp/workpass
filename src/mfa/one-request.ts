/**
 * One approval request at a time per person, sign-ins and apps together: the newest. Starting one ends whatever still
 * waited, so an approval device never shows two sets of numbers.
 */

import type { Env } from "../env";

/**
 * Ends every other waiting request. Run in one batch right after the insert of the new one, which it looks for: a
 * request that was not stored ends nothing. A sign-in ends as `expired` ahead of its time, which is how its waiting
 * screen knows (`wasReplaced`); an app hears what it hears of a request whose time is over.
 */
export function endOlderRequests(env: Env, userId: string, newest: { signIn: string } | { app: string }, now: number): D1PreparedStatement[] {
  const id = "signIn" in newest ? newest.signIn : newest.app;
  const made = "signIn" in newest ? "EXISTS (SELECT 1 FROM mfa_push_challenges WHERE id = ?3)" : "EXISTS (SELECT 1 FROM oauth_ciba_requests WHERE auth_req_id_hash = ?3)";
  return [
    env.DB.prepare(`UPDATE mfa_push_challenges SET status = 'expired', decided_at = ?1 WHERE user_id = ?2 AND status = 'pending' AND expires_at > ?1 AND id <> ?3 AND ${made}`)
      .bind(new Date(now).toISOString(), userId, id),
    env.DB.prepare(`UPDATE oauth_ciba_requests SET expires_at = ?1 - 1 WHERE user_id = ?2 AND status = 'pending' AND expires_at > ?1 AND auth_req_id_hash <> ?3 AND ${made}`)
      .bind(now, userId, id),
  ];
}

export const wasReplaced = (challenge: { status: string; expires_at: string }, now = new Date()): boolean =>
  challenge.status === "expired" && challenge.expires_at > now.toISOString();
