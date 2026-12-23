import type { Env } from "../env";

const WORKFLOW_RUN_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

export async function ensureHooksWorkflowsSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS inline_hooks (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      hook_type TEXT NOT NULL CHECK (hook_type IN ('token.pre_issue','saml.pre_issue','registration.pre_create')),
      endpoint_url TEXT NOT NULL,
      secret_encrypted TEXT NOT NULL,
      timeout_ms INTEGER NOT NULL DEFAULT 2500 CHECK (timeout_ms BETWEEN 500 AND 5000),
      fail_mode TEXT NOT NULL DEFAULT 'fail_closed' CHECK (fail_mode IN ('fail_open','fail_closed')),
      enabled INTEGER NOT NULL DEFAULT 0,
      last_invoked_at TEXT,
      last_status TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS inline_hooks_enabled_type_idx
      ON inline_hooks (hook_type, created_at, id) WHERE enabled = 1`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS automation_workflows (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      trigger_event_type TEXT NOT NULL,
      condition_outcome TEXT CHECK (condition_outcome IN ('success','failure','denied') OR condition_outcome IS NULL),
      steps_json TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0,
      last_run_at TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS automation_workflows_enabled_event_idx
      ON automation_workflows (trigger_event_type, created_at, id) WHERE enabled = 1`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS automation_workflow_runs (
      id TEXT PRIMARY KEY,
      workflow_id TEXT NOT NULL REFERENCES automation_workflows(id) ON DELETE CASCADE,
      trigger_event_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('succeeded','failed','skipped')),
      step_results_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE (workflow_id, trigger_event_id)
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS automation_workflow_runs_created_idx
      ON automation_workflow_runs (created_at)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS automation_workflow_runs_history_idx
      ON automation_workflow_runs (workflow_id, created_at DESC, id)`),
  ]);
}

export async function cleanupHooksWorkflowsLogs(env: Env, now = new Date()): Promise<void> {
  const cutoff = new Date(now.getTime() - WORKFLOW_RUN_RETENTION_MS).toISOString();
  await env.DB.prepare("DELETE FROM automation_workflow_runs WHERE created_at < ?").bind(cutoff).run();
}
