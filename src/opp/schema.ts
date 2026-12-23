import type { Env } from '../env';

export async function ensureOppSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS opp_agents (id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, application_slug TEXT, token_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last_poll_at TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS opp_jobs (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES opp_agents(id) ON DELETE CASCADE, action TEXT NOT NULL CHECK (action IN ('create_user','update_user','deactivate_user','sync_group')), target_external_id TEXT, payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','leased','succeeded','failed')), lease_id TEXT, lease_expires_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, result_external_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`).run();
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS opp_jobs_agent_queue ON opp_jobs(agent_id, status, created_at)').run();
}
