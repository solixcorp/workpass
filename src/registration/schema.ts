import type { Env } from "../env";

export async function ensureRegistrationSchema(env: Env): Promise<void> {
  for (const sql of [
    `CREATE TABLE IF NOT EXISTS self_service_registration_config (
      id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0,
      allowed_email_domains TEXT NOT NULL DEFAULT '[]', require_admin_approval INTEGER NOT NULL DEFAULT 0,
      default_group_ids TEXT NOT NULL DEFAULT '[]', registration_fields_json TEXT NOT NULL DEFAULT '[]',
      updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS self_service_registrations (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL,
      attributes_json TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL CHECK (status IN ('pending_approval','activated','rejected')),
      user_id TEXT, decided_by TEXT, decided_at TEXT, created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS progressive_profile_prompts (
      id TEXT PRIMARY KEY, attribute_key TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '', field_type TEXT NOT NULL DEFAULT 'text' CHECK (field_type IN ('text','select')),
      options_json TEXT NOT NULL DEFAULT '[]', min_login_count INTEGER NOT NULL DEFAULT 1,
      target_group_ids TEXT NOT NULL DEFAULT '[]', required INTEGER NOT NULL DEFAULT 1,
      position INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL, created_at TEXT NOT NULL
    )`,
  ]) await env.DB.prepare(sql).run();
}
