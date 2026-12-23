import type { Env } from '../env';

export async function ensureX509Schema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS x509_trust_anchors (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, subject_dn TEXT NOT NULL,
      fingerprint_sha256 TEXT NOT NULL UNIQUE, certificate_pem TEXT NOT NULL,
      allowed_email_domains TEXT NOT NULL DEFAULT '[]', revoked_serials TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS x509_user_bindings (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
      anchor_id TEXT NOT NULL REFERENCES x509_trust_anchors(id) ON DELETE CASCADE,
      serial_hex TEXT NOT NULL, fingerprint_sha256 TEXT NOT NULL UNIQUE, subject_email TEXT NOT NULL,
      created_at TEXT NOT NULL, last_used_at TEXT NOT NULL
    )`),
  ]);
}
