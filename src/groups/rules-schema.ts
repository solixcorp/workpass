import type { Env } from "../env";

export async function ensureGroupRulesSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS directory_group_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      conditions_json TEXT NOT NULL,
      match_mode TEXT NOT NULL DEFAULT 'all' CHECK (match_mode IN ('all','any')),
      target_group_ids TEXT NOT NULL,
      excluded_user_ids TEXT NOT NULL DEFAULT '[]',
      remove_when_unmatched INTEGER NOT NULL DEFAULT 1,
      enabled INTEGER NOT NULL DEFAULT 0,
      last_evaluated_at TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS directory_group_rule_memberships (
      rule_id TEXT NOT NULL REFERENCES directory_group_rules(id) ON DELETE CASCADE,
      group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (rule_id, group_id, user_id)
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS directory_group_rule_memberships_group_user_idx ON directory_group_rule_memberships (group_id, user_id)"),
  ]);
}
