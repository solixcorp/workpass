import type { Env } from "../env";

export async function ensureCustomAuthServersSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS custom_authorization_servers (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      audiences TEXT NOT NULL,
      scopes TEXT NOT NULL,
      claim_rules TEXT NOT NULL DEFAULT '[]',
      access_token_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
      signing_kid TEXT NOT NULL,
      private_jwk_encrypted TEXT NOT NULL,
      public_jwk TEXT NOT NULL,
      previous_public_jwk TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS custom_auth_server_policies (
      id TEXT PRIMARY KEY,
      server_id TEXT NOT NULL REFERENCES custom_authorization_servers(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      allowed_client_ids TEXT NOT NULL DEFAULT '[]',
      allowed_group_ids TEXT NOT NULL DEFAULT '[]',
      allowed_grants TEXT NOT NULL DEFAULT '["authorization_code","client_credentials"]',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS custom_auth_codes (
      code_hash TEXT PRIMARY KEY,
      server_id TEXT NOT NULL,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL,
      scope TEXT NOT NULL,
      audience TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      nonce TEXT,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS custom_auth_server_policies_server_idx ON custom_auth_server_policies (server_id)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS custom_auth_codes_expiry_idx ON custom_auth_codes (expires_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS custom_auth_codes_server_idx ON custom_auth_codes (server_id)"),
  ]);
}

export async function cleanupCustomAuthCodes(env: Env, now = new Date()): Promise<void> {
  await env.DB.prepare("DELETE FROM custom_auth_codes WHERE expires_at <= ?").bind(now.toISOString()).run();
}
