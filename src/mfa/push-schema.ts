import type { Env } from "../env";

export async function ensurePushMfaSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_push_devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, label TEXT NOT NULL, public_key_jwk TEXT NOT NULL, key_thumbprint TEXT NOT NULL UNIQUE, push_endpoint TEXT, created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_push_challenges (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_token TEXT NOT NULL, correct_number INTEGER NOT NULL, options_json TEXT NOT NULL, challenge_nonce TEXT NOT NULL, context_label TEXT NOT NULL DEFAULT '', status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')), approved_device_id TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, decided_at TEXT)`),
  ]);
}

export async function cleanupPushChallenges(env: Env, now = new Date()): Promise<void> {
  const cutoff = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare("DELETE FROM mfa_push_challenges WHERE (decided_at IS NOT NULL AND decided_at < ?) OR (expires_at < ? AND status IN ('pending', 'expired'))").bind(cutoff, cutoff).run();
}
