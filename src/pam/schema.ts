import type { Env } from "../env";

const pendingSchema = new WeakMap<Env["DB"], Promise<void>>();

export function ensurePamSchema(env: Env): Promise<void> {
  const pending = pendingSchema.get(env.DB);
  if (pending) return pending;
  const schema = env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS pam_ssh_ca (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      private_jwk_encrypted TEXT NOT NULL,
      public_jwk TEXT NOT NULL,
      openssh_public_key TEXT NOT NULL,
      rotated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS pam_server_targets (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      protocol TEXT NOT NULL CHECK (protocol IN ('ssh','rdp')),
      hostname TEXT NOT NULL,
      port INTEGER NOT NULL,
      allowed_group_ids TEXT NOT NULL DEFAULT '[]',
      allowed_principals TEXT NOT NULL DEFAULT '[]',
      require_mfa INTEGER NOT NULL DEFAULT 1,
      max_ttl_seconds INTEGER NOT NULL DEFAULT 1800 CHECK (max_ttl_seconds BETWEEN 60 AND 28800),
      bastion_secret_encrypted TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS pam_issued_grants (
      id TEXT PRIMARY KEY,
      serial INTEGER NOT NULL UNIQUE,
      user_id TEXT NOT NULL,
      user_email TEXT NOT NULL,
      target_id TEXT NOT NULL REFERENCES pam_server_targets(id) ON DELETE CASCADE,
      protocol TEXT NOT NULL CHECK (protocol IN ('ssh','rdp')),
      principals_json TEXT NOT NULL,
      public_key_sha256 TEXT,
      ticket_hash TEXT UNIQUE,
      issued_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      revoked_at TEXT
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS pam_grant_expiry ON pam_issued_grants (expires_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS pam_grant_target ON pam_issued_grants (target_id)"),
    env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS pam_revoke_tickets_on_target_change
      AFTER UPDATE ON pam_server_targets
      WHEN OLD.protocol = 'rdp' AND (
        NEW.enabled = 0 OR NEW.hostname <> OLD.hostname OR NEW.port <> OLD.port
        OR NEW.allowed_group_ids <> OLD.allowed_group_ids OR NEW.allowed_principals <> OLD.allowed_principals
        OR NEW.require_mfa <> OLD.require_mfa OR NEW.bastion_secret_encrypted IS NOT OLD.bastion_secret_encrypted
      )
      BEGIN
        UPDATE pam_issued_grants SET revoked_at = NEW.updated_at
        WHERE target_id = NEW.id AND protocol = 'rdp' AND consumed_at IS NULL AND revoked_at IS NULL;
      END`),
  ]).then(() => {}).finally(() => pendingSchema.delete(env.DB));
  pendingSchema.set(env.DB, schema);
  return schema;
}

export async function cleanupPamState(env: Env, now = new Date()): Promise<void> {
  await ensurePamSchema(env);
  await env.DB.prepare("DELETE FROM pam_issued_grants WHERE expires_at <= ?").bind(now.toISOString()).run();
}
