import type { Env } from "../env";

export async function ensureFederationSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS external_identity_providers (
    id TEXT PRIMARY KEY NOT NULL, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('google', 'microsoft', 'okta', 'oidc')),
    issuer TEXT NOT NULL, client_id TEXT NOT NULL, sealed_client_secret TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '["openid","profile","email"]', email_domains TEXT NOT NULL DEFAULT '[]',
    jit_provisioning INTEGER NOT NULL DEFAULT 0 CHECK (jit_provisioning IN (0, 1)),
    auto_link_by_email INTEGER NOT NULL DEFAULT 1 CHECK (auto_link_by_email IN (0, 1)),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS federated_identities (
    id TEXT PRIMARY KEY NOT NULL, provider_id TEXT NOT NULL REFERENCES external_identity_providers (id) ON DELETE CASCADE,
    subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    email TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT NOT NULL, UNIQUE (provider_id, subject)
  )`).run();
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS federated_identities_user_idx ON federated_identities (user_id)').run();
}
