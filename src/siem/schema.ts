import type { Env } from "../env";

export async function ensureSiemSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audit_siem_streams (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('splunk_hec','datadog','sentinel','https_jsonl')),
    endpoint_url TEXT NOT NULL,
    workspace_id TEXT,
    credentials_encrypted TEXT NOT NULL,
    event_types_json TEXT NOT NULL DEFAULT '[]',
    cursor_occurred_at TEXT,
    cursor_event_id TEXT,
    delivered_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    last_delivered_at TEXT,
    last_error TEXT,
    enabled INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`).run();
}
