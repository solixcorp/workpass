import type { Env } from '../env';

export async function ensureAccessGatewaySchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS access_gateway_apps (
    id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    upstream_origin TEXT NOT NULL, allowed_group_ids TEXT NOT NULL DEFAULT '[]',
    require_mfa INTEGER NOT NULL DEFAULT 0, header_user TEXT NOT NULL DEFAULT 'X-Remote-User',
    mfa_methods TEXT NOT NULL DEFAULT '',
    header_email TEXT NOT NULL DEFAULT 'X-Remote-Email', header_name TEXT NOT NULL DEFAULT 'X-Remote-Name',
    header_groups TEXT NOT NULL DEFAULT 'X-Remote-Groups', secret_encrypted TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    mfa_max_age_seconds INTEGER CHECK (mfa_max_age_seconds IS NULL OR mfa_max_age_seconds = 0 OR
      (typeof(mfa_max_age_seconds) = 'integer' AND mfa_max_age_seconds BETWEEN 60 AND 86400))
  )`).run();
}
