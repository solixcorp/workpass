import type { Env } from "../env";

export async function ensureAppActivitySchema(env: Env): Promise<void> {
  const providerTables = await env.DB.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'
    AND name IN ('oauthClient', 'oauthAccessToken', 'oauthRefreshToken', 'oauthConsent')`).all<{ name: string }>();
  const exists = new Set(providerTables.results.map((table) => table.name));
  const sql = [
    `CREATE TABLE IF NOT EXISTS app_disclosures (
      subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
      channel TEXT NOT NULL, digest TEXT NOT NULL, fields TEXT NOT NULL, sealed_values TEXT NOT NULL,
      first_at INTEGER NOT NULL, last_at INTEGER NOT NULL, count INTEGER NOT NULL,
      PRIMARY KEY (subject, user_id, channel, digest)
    )`,
    "CREATE INDEX IF NOT EXISTS app_disclosures_expiry_idx ON app_disclosures (last_at)",
    "CREATE INDEX IF NOT EXISTS app_disclosures_user_idx ON app_disclosures (user_id)",
    "CREATE INDEX IF NOT EXISTS app_disclosures_subject_time_idx ON app_disclosures (subject, last_at DESC)",
    `CREATE TABLE IF NOT EXISTS app_activity_events (
      id TEXT PRIMARY KEY, subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
      kind TEXT NOT NULL, method TEXT NOT NULL, reason TEXT, occurred_at TEXT NOT NULL,
      ip TEXT, country TEXT, region TEXT, city TEXT, device TEXT
    )`,
    "CREATE INDEX IF NOT EXISTS app_activity_events_subject_time_idx ON app_activity_events (subject, occurred_at DESC)",
    "CREATE INDEX IF NOT EXISTS app_activity_events_subject_user_time_idx ON app_activity_events (subject, user_id, occurred_at DESC)",
    "CREATE INDEX IF NOT EXISTS app_activity_events_user_idx ON app_activity_events (user_id)",
    "CREATE INDEX IF NOT EXISTS app_activity_events_expiry_idx ON app_activity_events (occurred_at)",
    "CREATE INDEX IF NOT EXISTS app_grants_subject_user_time_idx ON app_grant_events (subject, user_id, occurred_at DESC)",
    `CREATE INDEX IF NOT EXISTS app_audit_refusals_subject_idx ON audit_events
      (json_extract(CASE WHEN json_valid(event_context) THEN event_context END, '$.subject'), occurred_at DESC)
      WHERE event_type IN ('authentication.location.denied', 'authentication.fingerprint.risk_deny') AND outcome = 'failure'`,
    "CREATE INDEX IF NOT EXISTS first_app_access_subject_idx ON first_app_access (subject, user_id)",
    "CREATE INDEX IF NOT EXISTS applications_protocol_binding_idx ON applications (protocol, binding)",
    ...[["oauthAccessToken", "oauth_access"], ["oauthRefreshToken", "oauth_refresh"], ["oauthConsent", "oauth_consent"]]
      .filter(([table]) => exists.has(table!))
      .map(([table, index]) => `CREATE INDEX IF NOT EXISTS ${index}_app_people_idx ON "${table}" (clientId, userId)`),
    "CREATE INDEX IF NOT EXISTS saml_active_sessions_app_people_idx ON saml_active_sessions (entity_id, user_id)",
    `CREATE TRIGGER IF NOT EXISTS app_activity_registry_delete AFTER DELETE ON applications BEGIN
      DELETE FROM app_disclosures WHERE subject = 'app:' || OLD.id OR (subject = OLD.protocol || ':' || OLD.binding
        AND NOT EXISTS (SELECT 1 FROM applications WHERE protocol = OLD.protocol AND binding = OLD.binding));
      DELETE FROM app_activity_events WHERE subject = 'app:' || OLD.id OR (subject = OLD.protocol || ':' || OLD.binding
        AND NOT EXISTS (SELECT 1 FROM applications WHERE protocol = OLD.protocol AND binding = OLD.binding));
    END`,
    ...([
      ["access_gateway_apps", "'gateway:' || OLD.slug"],
      ["oauth1_consumers", "'oauth1:' || OLD.consumer_key"],
      ['"oauthClient"', "'oidc:' || OLD.clientId"],
      ["saml_service_providers", "'saml:' || OLD.entity_id"],
      ["wsfed_relying_parties", "'wsfed:' || OLD.realm"],
      ["swa_applications", "'swa:' || OLD.origin"],
    ] as const).flatMap(([table, subject], index) => table === '"oauthClient"' && !exists.has("oauthClient") ? [] : [`CREATE TRIGGER IF NOT EXISTS app_activity_provider_delete_${index} AFTER DELETE ON ${table} BEGIN
      DELETE FROM app_disclosures WHERE subject = ${subject};
      DELETE FROM app_activity_events WHERE subject = ${subject};
    END`]),
  ];
  await env.DB.batch(sql.map((statement) => env.DB.prepare(statement)));
}
