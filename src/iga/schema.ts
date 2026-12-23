import { oidcAccessWithdrawalStatements } from "../db/oidc-offboarding";
import type { Env } from "../env";

const schema = [
  `CREATE TABLE IF NOT EXISTS iga_approval_workflows (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, subject TEXT NOT NULL UNIQUE,
    stages_json TEXT NOT NULL, granted_ttl_seconds INTEGER NOT NULL DEFAULT 28800,
    chatops_kind TEXT CHECK (chatops_kind IN ('slack','teams') OR chatops_kind IS NULL),
    chatops_webhook_url TEXT, chatops_secret_encrypted TEXT, enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS iga_staged_requests (
    id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL REFERENCES iga_approval_workflows(id) ON DELETE CASCADE,
    subject TEXT NOT NULL, requester_user_id TEXT NOT NULL, justification TEXT NOT NULL,
    current_stage INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','cancelled','expired','revoked')),
    granted_expires_at TEXT, created_at TEXT NOT NULL, decided_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS iga_stage_decisions (
    request_id TEXT NOT NULL REFERENCES iga_staged_requests(id) ON DELETE CASCADE,
    stage_index INTEGER NOT NULL, reviewer_user_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approve','deny')),
    via TEXT NOT NULL CHECK (via IN ('web','chatops')), note TEXT, decided_at TEXT NOT NULL,
    PRIMARY KEY (request_id, stage_index, reviewer_user_id)
  )`,
  `CREATE TABLE IF NOT EXISTS iga_chatops_nonces (
    workflow_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at TEXT NOT NULL,
    PRIMARY KEY (workflow_id, nonce)
  )`,
  `CREATE TABLE IF NOT EXISTS access_certification_campaigns (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    scope_type TEXT NOT NULL CHECK (scope_type IN ('group','application')),
    scope_target_id TEXT NOT NULL, reviewer_user_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','completed','cancelled')),
    due_at TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, completed_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS access_certification_items (
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL REFERENCES access_certification_campaigns(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL, user_email TEXT NOT NULL, user_name TEXT NOT NULL,
    entitlement_kind TEXT NOT NULL CHECK (entitlement_kind IN ('group_member','temporal_grant')),
    entitlement_ref TEXT NOT NULL,
    decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending','certified','revoked')),
    decided_by TEXT, decision_note TEXT, decided_at TEXT,
    UNIQUE (campaign_id, user_id, entitlement_kind, entitlement_ref)
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS iga_pending_request_idx
    ON iga_staged_requests(requester_user_id, subject) WHERE status = 'pending'`,
  `CREATE INDEX IF NOT EXISTS iga_active_grant_idx
    ON iga_staged_requests(requester_user_id, subject, granted_expires_at) WHERE status = 'approved'`,
  `CREATE INDEX IF NOT EXISTS iga_grant_expiry_idx ON iga_staged_requests(granted_expires_at) WHERE status = 'approved'`,
  `CREATE INDEX IF NOT EXISTS iga_nonce_expiry_idx ON iga_chatops_nonces(expires_at)`,
  `CREATE INDEX IF NOT EXISTS iga_campaign_reviewer_idx ON access_certification_campaigns(reviewer_user_id, status)`,
  `CREATE INDEX IF NOT EXISTS iga_item_decision_idx ON access_certification_items(campaign_id, decision)`,
  `CREATE TRIGGER IF NOT EXISTS iga_apply_stage_decision AFTER INSERT ON iga_stage_decisions
   BEGIN
    UPDATE iga_staged_requests SET status = 'denied', decided_at = NEW.decided_at
    WHERE id = NEW.request_id AND status = 'pending' AND current_stage = NEW.stage_index AND NEW.decision = 'deny';

    UPDATE iga_staged_requests SET
      status = CASE WHEN current_stage + 1 = json_array_length(w.stages_json) THEN 'approved' ELSE 'pending' END,
      decided_at = CASE WHEN current_stage + 1 = json_array_length(w.stages_json) THEN NEW.decided_at END,
      granted_expires_at = CASE WHEN current_stage + 1 = json_array_length(w.stages_json)
        THEN strftime('%Y-%m-%dT%H:%M:%fZ', NEW.decided_at, '+' || w.granted_ttl_seconds || ' seconds') END,
      current_stage = min(current_stage + 1, json_array_length(w.stages_json) - 1)
    FROM iga_approval_workflows w
    WHERE iga_staged_requests.id = NEW.request_id AND workflow_id = w.id
      AND status = 'pending' AND current_stage = NEW.stage_index AND NEW.decision = 'approve'
      AND (SELECT count(*) FROM iga_stage_decisions
        WHERE request_id = NEW.request_id AND stage_index = NEW.stage_index AND decision = 'approve')
        >= json_extract(w.stages_json, '$[' || current_stage || '].minApprovals');
   END`,
];

const initialized = new WeakMap<D1Database, Promise<void>>();

export async function ensureIgaSchema(env: Env): Promise<void> {
  let ready = initialized.get(env.DB);
  if (!ready) {
    ready = env.DB.batch(schema.map((sql) => env.DB.prepare(sql))).then(() => undefined).catch((error) => {
      initialized.delete(env.DB);
      throw error;
    });
    initialized.set(env.DB, ready);
  }
  await ready;
}

/** Resolve OIDC clients linked to a protocol, registry, or group entitlement. */
export function oidcClientsForIgaSubjectSql(subjectSql: string): string {
  return `WITH linked(subject) AS (${subjectSql})
    SELECT substr(subject, 6) AS id FROM linked WHERE substr(subject, 1, 5) = 'oidc:'
    UNION SELECT a.binding FROM applications a JOIN linked s ON s.subject = 'app:' || a.slug WHERE a.protocol = 'oidc'
    UNION SELECT substr(p.subject, 6) FROM app_policy_groups p JOIN linked s ON s.subject = 'group:' || p.group_id
      WHERE substr(p.subject, 1, 5) = 'oidc:'
    UNION SELECT a.binding FROM applications a JOIN app_policy_groups p ON p.subject = 'app:' || a.slug
      JOIN linked s ON s.subject = 'group:' || p.group_id WHERE a.protocol = 'oidc'
    UNION SELECT a.binding FROM applications a JOIN app_entitlements e ON e.application_id = a.id
      JOIN app_entitlement_groups g ON g.entitlement_id = e.id
      JOIN linked s ON s.subject = 'group:' || g.group_id WHERE a.protocol = 'oidc'`;
}

export async function cleanupIgaState(env: Env, now = new Date()): Promise<void> {
  await ensureIgaSchema(env);
  const cutoff = now.toISOString();
  await env.DB.prepare("DELETE FROM iga_chatops_nonces WHERE expires_at <= ?").bind(cutoff).run();
  const { results: expired } = await env.DB.prepare(
    `SELECT id, requester_user_id, subject FROM iga_staged_requests
     WHERE status = 'approved' AND granted_expires_at <= ? ORDER BY granted_expires_at LIMIT 100`,
  ).bind(cutoff).all<{ id: string; requester_user_id: string; subject: string }>();
  for (const request of expired) {
    const clients = await env.DB.prepare(oidcClientsForIgaSubjectSql("SELECT ?"))
      .bind(request.subject).all<{ id: string | null }>();
    const { userMayUseOidcClient } = await import("../access/policies");
    const statements: D1PreparedStatement[] = [];
    for (const { id } of clients.results) {
      if (!id || await userMayUseOidcClient(env, request.requester_user_id, id).catch(() => false)) continue;
      statements.push(...oidcAccessWithdrawalStatements(env, id, request.requester_user_id, {
        sql: `EXISTS (SELECT 1 FROM iga_staged_requests WHERE id = ? AND status = 'approved' AND granted_expires_at <= ?)`,
        args: [request.id, cutoff],
      }));
    }
    await env.DB.batch([
      ...statements,
      env.DB.prepare(`UPDATE iga_staged_requests SET status = 'expired'
        WHERE id = ? AND status = 'approved' AND granted_expires_at <= ?`).bind(request.id, cutoff),
    ]);
  }
}
