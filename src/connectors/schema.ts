import type { Env } from '../env';

export async function ensureConnectorsSchema(env: Env): Promise<void> {
  for (const sql of [
    `CREATE TABLE IF NOT EXISTS directory_connectors (id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('active_directory','openldap')), token_hash TEXT NOT NULL, allowed_domains TEXT NOT NULL DEFAULT '[]', sync_groups INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, last_heartbeat_at TEXT, last_sync_at TEXT, last_sync_summary TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS directory_connector_links (connector_id TEXT NOT NULL REFERENCES directory_connectors(id) ON DELETE CASCADE, external_id TEXT NOT NULL, user_id TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (connector_id, external_id))`,
    `CREATE TABLE IF NOT EXISTS radius_clients (id TEXT PRIMARY KEY, name TEXT NOT NULL, nas_identifier TEXT NOT NULL UNIQUE, secret_encrypted TEXT NOT NULL, allowed_ips TEXT NOT NULL DEFAULT '[]', allowed_group_ids TEXT NOT NULL DEFAULT '[]', require_otp INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, last_auth_at TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS radius_request_nonces (nas_identifier TEXT NOT NULL, nonce TEXT NOT NULL, expires_at TEXT NOT NULL, PRIMARY KEY (nas_identifier, nonce))`,
  ]) await env.DB.prepare(sql).run();
}

export async function cleanupRadiusNonces(env: Env, now = new Date()): Promise<void> {
  await env.DB.prepare('DELETE FROM radius_request_nonces WHERE expires_at <= ?').bind(now.toISOString()).run();
}
