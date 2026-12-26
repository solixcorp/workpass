import type { Env } from "../env";
import { ensureExternalAccountTables } from "../accounts/external-access";
import { ensureAccountDisplayNames } from "../accounts/schema";
import { ensureAccountLifecycleGuards } from "./account-lifecycle";
import { ensureProfileChangeSchema } from "../users/profile-change-schema";
import { ensureScimGroupSyncSchema } from "../scim/group-sync";
import { ensureFederationSchema } from "../federation/schema";
import { AUDIT_TRACE_SQL } from "../audit/trace-code";
import { ensurePushMfaSchema } from "../mfa/push-schema";
import { ensureX509Schema } from "../x509/schema";
import { ensureAdvancedOidcSchema } from "../oauth/advanced-oidc-schema";
import { ensureJwtBearerSchema } from "../token/jwt-bearer-jag";
import { ensureCustomAuthServersSchema } from "../cas/schema";
import { ensureSamlExtendedSchema } from "../saml/encryption";
import { ensureSwaVaultSchema } from "../swa/vault";
import { ensureInboundSamlFederationSchema } from "../federation/saml-inbound";
import { ensureConnectorsSchema } from "../connectors/schema";
import { ensureScimOauthSchema } from "../scim/oauth-token";
import { ensureOppSchema } from "../opp/schema";
import { ensureGroupRulesSchema } from "../groups/rules-schema";
import { ensureIgaSchema } from "../iga/schema";
import { ensureDevicePostureSchema } from "../posture/schema";
import { ensureAppOpeningSchema } from "../access/app-opening-store";
import { ensureDbscSchema } from "../security/dbsc";
import { ensureLocationProofChallengeSchema } from "../security/location-envelope";
import { ensureRegistrationSchema } from "../registration/schema";
import { ensureDelegatedRbacSchema } from "../security/delegated-rbac";
import { ensureHooksWorkflowsSchema } from "../hooks/schema";
import { ensureSiemSchema } from "../siem/schema";
import { ensureAccessGatewaySchema } from "../gateway/schema";
import { ensurePamSchema } from "../pam/schema";
import { ensureIpIntelSchema } from "../network/ip-intel-store";
import { ensureAppActivitySchema } from "../applications/activity-schema";
import { ensureOAuth1Tables } from "../oauth1/store";
import { ensureDeviceCheckTables } from "../security/device-check-schema";
import { installSessionLifetimeTriggers } from "./session-lifetime";
import { DAY_MS, idleExpiry, sessionPolicy } from "../security/session-policy";

// Only a concurrent migration adding the same column is safe to ignore.
async function addColumns(env: Env, table: string, ...definitions: string[]): Promise<void> {
  const columns = await env.DB.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
  for (const definition of definitions) {
    const name = definition.split(" ")[0];
    if (columns.results.some(column => column.name === name)) continue;
    try {
      await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${definition}`).run();
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes("duplicate column")) throw error;
    }
  }
}

export async function ensureApplicationTables(env: Env): Promise<void> {
  // Some isolated callers initialise application tables without Better Auth.
  // The real migration creates its user table first.
  const userColumns = await env.DB.prepare('PRAGMA table_info("user")').all<{ name: string }>();
  if (["id", "role", "banned"].every((name) => userColumns.results.some((column) => column.name === name))) {
    // Match comma-separated roles, including whitespace around role names.
    const isAdmin = (role: string) => `EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(${role}, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin')`;
    const otherAdmin = `EXISTS (SELECT 1 FROM "user" WHERE id != OLD.id AND COALESCE(banned, 0) = 0 AND ${isAdmin('role')})`;
    await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS protect_last_active_admin_update
      BEFORE UPDATE OF role, banned ON "user"
      WHEN COALESCE(OLD.banned, 0) = 0 AND ${isAdmin('OLD.role')}
        AND (COALESCE(NEW.banned, 0) != 0 OR NOT (${isAdmin('NEW.role')}))
        AND NOT ${otherAdmin}
      BEGIN SELECT RAISE(ABORT, 'last administrator'); END`).run();
    await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS protect_last_active_admin_delete
      BEFORE DELETE ON "user"
      WHEN COALESCE(OLD.banned, 0) = 0 AND ${isAdmin('OLD.role')} AND NOT ${otherAdmin}
      BEGIN SELECT RAISE(ABORT, 'last administrator'); END`).run();
  }
  // Telegram username shown to applications; better-auth never sees it.
  if (userColumns.results.some((column) => column.name === "id") && !userColumns.results.some((column) => column.name === "telegramUsername")) {
    try { await env.DB.prepare('ALTER TABLE "user" ADD COLUMN "telegramUsername" TEXT').run(); }
    catch (error) {
      if (!(error instanceof Error) || !error.message.includes("duplicate column")) throw error;
    }
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_server_material (
      id TEXT PRIMARY KEY NOT NULL,
      material TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_credential_records (
      user_id TEXT PRIMARY KEY NOT NULL,
      record TEXT NOT NULL,
      credential_identifier TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_login_transcripts (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      client_identity TEXT,
      expected TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS opaque_registration_identities (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    credential_identifier TEXT NOT NULL
  )`).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_password_change_transcripts (
      id TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL, session_digest TEXT NOT NULL,
      expected TEXT NOT NULL, record_snapshot TEXT NOT NULL, expires_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_password_confirmations (
      user_id TEXT NOT NULL, session_digest TEXT NOT NULL, record_snapshot TEXT NOT NULL,
      expires_at TEXT NOT NULL, claim TEXT, PRIMARY KEY (user_id, session_digest)
    )`,
  ).run();
  // Fingerprint event ids travel through the two-phase login on the
  // transcript row (added in place for existing databases).
  await addColumns(env, "opaque_login_transcripts", "fingerprint_event_id TEXT", "authenticator INTEGER NOT NULL DEFAULT 0");
  // The record a sign-in started with (its digest) must still be the account's
  // at finish; the blinded password is what name records are made from after it.
  await addColumns(env, "opaque_login_transcripts", "record_digest TEXT", "credential_request TEXT");
  // The authenticator code that came with the start, as src/access/app-opening-store.ts names it, to be spent at the finish.
  await addColumns(env, "opaque_login_transcripts", "authenticator_use TEXT");
  // One OPAQUE record per further sign-in name (a login name, or a new address
  // before it is confirmed), evaluated under that name only, so the answers for
  // two names of one account cannot be linked (src/auth/opaque-names.ts). The
  // account's own row in opaque_credential_records stays the password itself.
  // A name record counts only while main_digest names that row as it is now,
  // so replacing or removing the password (by any release) ends them all
  // without a trigger on the password row.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_name_records (
      user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
      credential_identifier TEXT NOT NULL,
      record TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      main_digest TEXT,
      PRIMARY KEY (user_id, credential_identifier)
    )`,
  ).run();
  await addColumns(env, "opaque_name_records", "main_digest TEXT");
  if (["id", "email", "username"].every((name) => userColumns.results.some((column) => column.name === name))) {
    // A name's record leaves with the name, whoever writes the account: from
    // the account that gives it up, and from every other account once one takes it.
    await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS opaque_name_records_follow_names
      AFTER UPDATE OF email, username ON "user" BEGIN
        DELETE FROM opaque_name_records WHERE user_id = NEW.id
          AND credential_identifier IN (lower(OLD.email), lower(OLD.username))
          AND credential_identifier IS NOT lower(NEW.email) AND credential_identifier IS NOT lower(NEW.username);
      END`).run();
    await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS opaque_name_records_taken_update
      AFTER UPDATE OF email, username ON "user" BEGIN
        DELETE FROM opaque_name_records WHERE user_id != NEW.id
          AND credential_identifier IN (lower(NEW.email), lower(NEW.username));
      END`).run();
    await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS opaque_name_records_taken_insert
      AFTER INSERT ON "user" BEGIN
        DELETE FROM opaque_name_records WHERE user_id != NEW.id
          AND credential_identifier IN (lower(NEW.email), lower(NEW.username));
      END`).run();
  }
  // Single-use permission, handed only to a client that has just proved the
  // password (and owes no second factor), to add the records of names that
  // have none yet: made from the blinded password of that proof, and counted
  // only once an exchange showed each opens (`staged` until then).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_name_tickets (
      ticket_digest TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      session_digest TEXT NOT NULL,
      names TEXT NOT NULL,
      record_snapshot TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      pending TEXT,
      blinded TEXT,
      staged TEXT
    )`,
  ).run();
  await addColumns(env, "opaque_name_tickets", "pending TEXT", "blinded TEXT", "staged TEXT");
  // A password sign-in that still owes its second factor: what an offer needs
  // once the factor is in (POST /api/opaque/names/offer). One per session.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS opaque_name_waits (
      session_digest TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      blinded TEXT NOT NULL,
      record_digest TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS opaque_name_tickets_expiry_idx ON opaque_name_tickets (expires_at)").run();
  // Codes that sign somebody in without a password (src/auth/login-codes.ts).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS login_codes (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      channel TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS login_codes_expiry_idx ON login_codes (expires_at)").run();
  // One short reservation per code check, retained only for wrong answers.
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS code_verification_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    bucket TEXT NOT NULL,
    failed INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS code_attempts_bucket_idx ON code_verification_attempts (bucket, expires_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS code_attempts_expiry_idx ON code_verification_attempts (expires_at)").run();
  // Sessions such a code opened: another code is no second factor for them.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS session_first_factors (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      method TEXT NOT NULL CHECK (method IN ('email', 'sms')),
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS opaque_transcript_expiry_idx ON opaque_login_transcripts (expires_at)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS audit_events (
      id TEXT PRIMARY KEY NOT NULL,
      occurred_at TEXT NOT NULL,
      actor_user_id TEXT,
      target_user_id TEXT,
      event_type TEXT NOT NULL,
      outcome TEXT NOT NULL,
      request_path TEXT NOT NULL,
      log_pos INTEGER,
      content_hash TEXT
    )`,
  ).run();
  // Databases created before tamper-evidence columns existed are altered in
  // place; a missing column raises and is retried by re-running migration.
  try {
    await env.DB.prepare("ALTER TABLE audit_events ADD COLUMN log_pos INTEGER").run();
  } catch {
    // Column already present.
  }
  try {
    await env.DB.prepare("ALTER TABLE audit_events ADD COLUMN client_ip TEXT").run();
  } catch {
    // Column already present.
  }
  try {
    await env.DB.prepare("ALTER TABLE audit_events ADD COLUMN event_context TEXT").run();
  } catch {
    // Column already present.
  }
  try {
    await env.DB.prepare("ALTER TABLE audit_events ADD COLUMN hash_version INTEGER").run();
  } catch {
    // Column already present.
  }
  // Notification rules dispatch matched events to transports; the pending
  // queue drains from the scheduled worker.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS notification_rules (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      transports TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS pending_event_notifications (
      id TEXT PRIMARY KEY NOT NULL,
      rule_id TEXT NOT NULL REFERENCES notification_rules (id) ON DELETE CASCADE,
      event_id TEXT NOT NULL REFERENCES audit_events (id) ON DELETE CASCADE,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS pending_event_notifications_rule_idx ON pending_event_notifications (rule_id, created_at)",
  ).run();
  try {
    await env.DB.prepare("ALTER TABLE audit_events ADD COLUMN content_hash TEXT").run();
  } catch {
    // Column already present.
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_log_pos_idx ON audit_events (log_pos)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_occurred_at_idx ON audit_events (occurred_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_order_idx ON audit_events (occurred_at DESC, id DESC)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_actor_idx ON audit_events (actor_user_id, occurred_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_target_idx ON audit_events (target_user_id, occurred_at)",
  ).run();
  await env.DB.prepare(
    `CREATE INDEX IF NOT EXISTS audit_events_trace_idx ON audit_events (${AUDIT_TRACE_SQL}) WHERE ${AUDIT_TRACE_SQL} IS NOT NULL`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS bootstrap_state (
      slot INTEGER PRIMARY KEY CHECK (slot = 1),
      claimed_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS fingerprint_event_claims (
      event_id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      context TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      claim_token TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS fingerprint_event_claims_expires_idx ON fingerprint_event_claims (expires_at)",
  ).run();
  const claimColumns = await env.DB.prepare("PRAGMA table_info(fingerprint_event_claims)")
    .all<{ name: string }>();
  if (!claimColumns.results.some((column) => column.name === "claim_token")) {
    await env.DB.prepare("ALTER TABLE fingerprint_event_claims ADD COLUMN claim_token TEXT").run();
  }
  if (!claimColumns.results.some((column) => column.name === "consumed_at")) {
    await env.DB.prepare("ALTER TABLE fingerprint_event_claims ADD COLUMN consumed_at TEXT").run();
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS trusted_devices (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      visitor_digest TEXT NOT NULL,
      label TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      UNIQUE (user_id, visitor_digest)
    )`,
  ).run();
  // Before the apps-page offer, every enrollment required a fresh second verification.
  await addColumns(env, "trusted_devices", "mfa_verified INTEGER NOT NULL DEFAULT 1", "browser_digest TEXT",
    "idle_ms INTEGER", "absolute_expires_at TEXT");
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS trusted_devices_user_active_idx ON trusted_devices (user_id, revoked_at, expires_at)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS auth_device_observations (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      visitor_digest TEXT NOT NULL,
      network_digest TEXT,
      country_code TEXT,
      occurred_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS auth_device_observations_user_time_idx ON auth_device_observations (user_id, occurred_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS auth_device_observations_time_idx ON auth_device_observations (occurred_at)",
  ).run();
  const observationColumns = await env.DB.prepare("PRAGMA table_info(auth_device_observations)")
    .all<{ name: string }>();
  if (!observationColumns.results.some((column) => column.name === "network_digest")) {
    await env.DB.prepare("ALTER TABLE auth_device_observations ADD COLUMN network_digest TEXT").run();
  }
  // Travel-plausibility coordinates: server-resolved points only (event
  // geolocation or a country centroid); never raw IP addresses.
  if (!observationColumns.results.some((column) => column.name === "latitude")) {
    await env.DB.prepare("ALTER TABLE auth_device_observations ADD COLUMN latitude REAL").run();
  }
  if (!observationColumns.results.some((column) => column.name === "longitude")) {
    await env.DB.prepare("ALTER TABLE auth_device_observations ADD COLUMN longitude REAL").run();
  }
  if (!observationColumns.results.some((column) => column.name === "geo_source")) {
    await env.DB.prepare("ALTER TABLE auth_device_observations ADD COLUMN geo_source TEXT").run();
  }
  // The verdict and the provider signals behind each observation, so a device's
  // trust can be explained to its owner and inspected by an administrator.
  for (const column of ["risk_action", "risk_reasons", "signals"]) {
    if (!observationColumns.results.some((entry) => entry.name === column)) {
      await env.DB.prepare(`ALTER TABLE auth_device_observations ADD COLUMN ${column} TEXT`).run();
    }
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS fingerprint_risk_decisions (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      event_id TEXT,
      action TEXT NOT NULL,
      reasons TEXT NOT NULL,
      request_path TEXT NOT NULL,
      occurred_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS fingerprint_risk_decisions_time_idx ON fingerprint_risk_decisions (occurred_at)",
  ).run();
  // Which app a decision was taken for (set on authorization requests).
  const decisionColumns = await env.DB.prepare("PRAGMA table_info(fingerprint_risk_decisions)")
    .all<{ name: string }>();
  if (!decisionColumns.results.some((column) => column.name === "subject")) {
    await env.DB.prepare("ALTER TABLE fingerprint_risk_decisions ADD COLUMN subject TEXT").run();
  }
  await ensureDeviceCheckTables(env);
  // What a user allowed or signed in to, with the device-risk verdict that was
  // current at that moment (a copy, so it outlives the decision's retention).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_grant_events (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      subject TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('consent', 'sign_in')),
      scopes TEXT,
      method TEXT,
      occurred_at TEXT NOT NULL,
      risk_action TEXT,
      risk_reasons TEXT,
      risk_at TEXT,
      risk_scope TEXT CHECK (risk_scope IN ('app', 'session')),
      country_code TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS app_grant_events_user_idx ON app_grant_events (user_id, occurred_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS app_grant_events_time_idx ON app_grant_events (occurred_at)",
  ).run();
  await addColumns(env, "app_grant_events", "authorization_only INTEGER NOT NULL DEFAULT 0");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS first_app_access (
      user_id TEXT NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
      subject TEXT NOT NULL,
      event_id TEXT,
      observed_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, subject)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS fingerprint_lookup_limits (
      budget_key TEXT PRIMARY KEY NOT NULL,
      window_start INTEGER NOT NULL,
      request_count INTEGER NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS scim_user_mappings (
      target_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      external_user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (target_id, user_id),
      UNIQUE (target_id, external_user_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS scim_operations (
      id TEXT PRIMARY KEY NOT NULL,
      target_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      operation TEXT NOT NULL CHECK (operation IN ('create', 'update', 'deactivate')),
      status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'succeeded', 'failed', 'outcome_unknown')),
      remote_status INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE UNIQUE INDEX IF NOT EXISTS scim_operations_active_idx
     ON scim_operations (target_id, user_id)
     WHERE status IN ('pending', 'in_progress', 'outcome_unknown')`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS scim_operations_status_created_idx ON scim_operations (status, created_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS scim_operations_target_created_idx ON scim_operations (target_id, created_at)").run();
  // Additive migration for operator reconciliation of abandoned operations.
  const scimColumns = await env.DB.prepare("PRAGMA table_info(scim_operations)").all<{ name: string }>();
  for (const [name, definition] of [["resolved_by", "TEXT"], ["resolved_at", "TEXT"], ["resolution_note", "TEXT"], ["abandoned", "INTEGER NOT NULL DEFAULT 0"]]) {
    if (!scimColumns.results.some((column) => column.name === name)) {
      try { await env.DB.prepare(`ALTER TABLE scim_operations ADD COLUMN ${name} ${definition}`).run(); }
      catch (error) {
        if (!(error instanceof Error) || !error.message.includes("duplicate column")) throw error;
      }
    }
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS directory_groups (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS directory_group_members (
      group_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      granted_by TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (group_id, user_id)
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS directory_group_members_user_idx ON directory_group_members (user_id)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS swa_applications (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      origin TEXT NOT NULL UNIQUE,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS swa_grants (
      nonce TEXT PRIMARY KEY NOT NULL,
      application_id TEXT NOT NULL REFERENCES swa_applications (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS swa_grants_application_idx ON swa_grants (application_id)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_access_policies (
      subject TEXT PRIMARY KEY NOT NULL,
      allowed_methods TEXT NOT NULL DEFAULT 'password,passkey',
      session_ttl_seconds INTEGER,
      bypass_window_seconds INTEGER NOT NULL DEFAULT 28800,
      enforcement_mode TEXT NOT NULL DEFAULT 'enforce' CHECK (enforcement_mode IN ('enforce', 'observe')),
      require_mfa INTEGER NOT NULL DEFAULT 0 CHECK (require_mfa IN (0, 1)),
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_policy_groups (
      subject TEXT NOT NULL,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (subject, group_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_issuance_history (
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      issued_at TEXT NOT NULL,
      enforcement_mode TEXT NOT NULL,
      method TEXT,
      PRIMARY KEY (subject, user_id, issued_at)
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS app_issuance_history_user_idx ON app_issuance_history (user_id, issued_at)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS mfa_hotp_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      label TEXT NOT NULL,
      secret_base32 TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,
  ).run();
  // Verify-gated enrollment (2026-11): a self-enrolled token stays pending
  // until its first code verifies; pre-existing rows and operator-attached
  // tokens (admin route) default to verified.
  const hotpColumns = await env.DB.prepare("PRAGMA table_info(mfa_hotp_tokens)").all<{ name: string }>();
  if (!hotpColumns.results.some((column) => column.name === "verified")) {
    await env.DB.prepare("ALTER TABLE mfa_hotp_tokens ADD COLUMN verified INTEGER NOT NULL DEFAULT 1").run();
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS mfa_hotp_tokens_user_idx ON mfa_hotp_tokens (user_id)",
  ).run();
  // One-time-code confirmation for OTP (SMS/email) second-factor enrollment:
  // the method only turns on after one issued code verifies (replaces the old
  // enable-now-verify-later flow).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS mfa_enroll_verifications (
      user_id TEXT PRIMARY KEY NOT NULL,
      code_digest TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
  ).run();
  // Fresh-reverification gate for adding any second factor: the acting
  // session must re-prove its password AND a second verification inside a
  // short window. One row per session; nothing here satisfies app policies.
  // An administrator's asking to remove a user: the second check that allows it has to be newer than this.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS user_removal_intents (
      session_token TEXT PRIMARY KEY NOT NULL,
      actor_user_id TEXT NOT NULL,
      target_user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS mfa_enroll_gates (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      password_at INTEGER,
      second_at INTEGER,
      code_digest TEXT,
      code_attempts INTEGER NOT NULL DEFAULT 0,
      code_expires_at INTEGER
    )`,
  ).run();
  // The sign-in name a self-service change is waiting on: the next password
  // proof of the session also registers it (src/users/profile-identity-routes.ts).
  await addColumns(env, "mfa_enroll_gates", "sign_in_name TEXT", "sign_in_name_at INTEGER");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS mfa_gate_transcripts (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      session_token TEXT NOT NULL,
      expected TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
  ).run();
  // As for sign-in: the password record the proof started with, and its blinded password.
  await addColumns(env, "mfa_gate_transcripts", "record_digest TEXT", "credential_request TEXT");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS wsfed_relying_parties (
      id TEXT PRIMARY KEY NOT NULL,
      realm TEXT NOT NULL UNIQUE,
      reply_url TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS saml_service_providers (
      id TEXT PRIMARY KEY NOT NULL,
      entity_id TEXT NOT NULL UNIQUE,
      acs_url TEXT NOT NULL,
      acs_urls TEXT NOT NULL DEFAULT '[]',
      slo_url TEXT,
      name_id_format TEXT NOT NULL DEFAULT 'emailAddress' CHECK (name_id_format IN ('emailAddress', 'persistent', 'transient', 'unspecified')),
      signing_certificate TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      want_authn_requests_signed INTEGER NOT NULL DEFAULT 1 CHECK (want_authn_requests_signed IN (0, 1))
    )`,
  ).run();
  await addColumns(env, "saml_service_providers",
    "want_authn_requests_signed INTEGER NOT NULL DEFAULT 1 CHECK (want_authn_requests_signed IN (0, 1))",
    "acs_urls TEXT NOT NULL DEFAULT '[]'", "slo_url TEXT",
    "name_id_format TEXT NOT NULL DEFAULT 'emailAddress' CHECK (name_id_format IN ('emailAddress', 'persistent', 'transient', 'unspecified'))",
  );
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS saml_attribute_mappings (
      provider_id TEXT NOT NULL REFERENCES saml_service_providers (id) ON DELETE CASCADE,
      position INTEGER NOT NULL,
      source TEXT NOT NULL,
      attribute_name TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (provider_id, attribute_name)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS saml_request_claims (
      provider_id TEXT NOT NULL,
      request_id TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (provider_id, request_id)
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS saml_request_claims_expiry_idx ON saml_request_claims (expires_at)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS session_mfa_proofs (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      verified_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS session_adaptive_mfa_exemptions (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (reason IN ('corporate_network', 'trusted_device')),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      source_id TEXT
    )`,
  ).run();
  // The place or the device an exemption rests on, looked at again whenever it is used.
  const exemptionColumns = await env.DB.prepare("PRAGMA table_info(session_adaptive_mfa_exemptions)").all<{ name: string }>();
  if (!exemptionColumns.results.some((column) => column.name === "source_id")) {
    await env.DB.prepare("ALTER TABLE session_adaptive_mfa_exemptions ADD COLUMN source_id TEXT").run();
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS session_adaptive_mfa_exemptions_user_idx ON session_adaptive_mfa_exemptions (user_id, expires_at)",
  ).run();
  // Multi-account switching: tenant-like accounts a user may belong to and
  // switch between (see docs/design/multi-accounts.md).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_members (
      account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
      granted_by TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (account_id, user_id)
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_members_user_idx ON account_members (user_id)",
  ).run();
  await ensureExternalAccountTables(env);
  await ensureAccountDisplayNames(env);
  // The active account is bound per session token, mirroring the
  // session_mfa_proofs pattern, so two sessions of the same user may hold
  // different account contexts and no Better Auth schema change is needed.
  // A secondary session_id column lets protocol claim release (OIDC `sid`)
  // resolve the account without holding raw session tokens in token
  // issuance paths.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_session_contexts (
      session_token TEXT PRIMARY KEY NOT NULL,
      session_id TEXT,
      user_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      switched_at TEXT NOT NULL
    )`,
  ).run();
  const contextColumns = await env.DB.prepare("PRAGMA table_info(account_session_contexts)")
    .all<{ name: string }>();
  if (!contextColumns.results.some((column) => column.name === "session_id")) {
    await env.DB.prepare("ALTER TABLE account_session_contexts ADD COLUMN session_id TEXT").run();
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_session_contexts_time_idx ON account_session_contexts (switched_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_session_contexts_session_idx ON account_session_contexts (session_id)",
  ).run();
  // Per-account authorization dimension: an access policy may additionally
  // require the user to hold membership in one account (null = no account
  // gate, the platform-wide default). Column added in place.
  try {
    await env.DB.prepare("ALTER TABLE app_access_policies ADD COLUMN required_account TEXT").run();
  } catch {
    // Column already present.
  }
  const appMfaColumns = await env.DB.prepare("PRAGMA table_info(app_access_policies)").all<{ name: string }>();
  if (!appMfaColumns.results.some((column) => column.name === "mfa_methods")) {
    await env.DB.prepare("ALTER TABLE app_access_policies ADD COLUMN mfa_methods TEXT NOT NULL DEFAULT ''").run();
  }
  await addColumns(env, "app_access_policies", `mfa_max_age_seconds INTEGER
      CHECK (mfa_max_age_seconds IS NULL OR mfa_max_age_seconds = 0 OR
        (typeof(mfa_max_age_seconds) = 'integer' AND mfa_max_age_seconds BETWEEN 60 AND 86400))`);
  await ensureAppOpeningSchema(env);
  await addColumns(env, "app_openings", "body_sealed INTEGER NOT NULL DEFAULT 0", "offered_methods TEXT NOT NULL DEFAULT ''",
    "factor_use TEXT", "factor_use_until INTEGER");
  await env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS app_openings_factor_use_idx ON app_openings (factor_use) WHERE factor_use IS NOT NULL").run();
  const proofMethodColumns = await env.DB.prepare("PRAGMA table_info(session_mfa_proofs)").all<{ name: string }>();
  if (!proofMethodColumns.results.some((column) => column.name === "methods")) {
    await env.DB.prepare("ALTER TABLE session_mfa_proofs ADD COLUMN methods TEXT NOT NULL DEFAULT 'unknown'").run();
  }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_otp_channels (
    user_id TEXT PRIMARY KEY NOT NULL, code_hash TEXT NOT NULL,
    channel TEXT NOT NULL, sent_at TEXT NOT NULL
  )`).run();
  // Per-application claim release policy: when a row exists for a subject it
  // gates which released claim kinds reach that application (an AND with the
  // global operator flags; no row keeps flag-only behavior).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS claim_release_policies (
      subject TEXT PRIMARY KEY NOT NULL,
      allow_account_claims INTEGER NOT NULL DEFAULT 1 CHECK (allow_account_claims IN (0, 1)),
      allow_user_attributes INTEGER NOT NULL DEFAULT 1 CHECK (allow_user_attributes IN (0, 1)),
      updated_by TEXT,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  // Per-application claim release policy: when a row exists for a subject it
  // gates which released claim kinds reach that application (an AND with the
  // global operator flags; no row keeps flag-only behavior). The optional
  // attribute allowlist narrows the released user-attribute keys further
  // (in-place column).
  try {
    await env.DB.prepare("ALTER TABLE claim_release_policies ADD COLUMN attribute_allowlist TEXT").run();
  } catch {
    // Column already present.
  }
  // Group/account attributes release: per-application columns added in place
  // (an AND with the operator flags, like the other release kinds).
  try {
    await env.DB.prepare("ALTER TABLE claim_release_policies ADD COLUMN allow_account_attributes INTEGER").run();
  } catch {
    // Column already present.
  }
  try {
    await env.DB.prepare("ALTER TABLE claim_release_policies ADD COLUMN allow_group_attributes INTEGER").run();
  } catch {
    // Column already present.
  }
  // Applications: the authentik-style unified registry over every backed
  // protocol (saml, wsfed, oidc, swa) plus plain bookmark apps (no binding,
  // launch URL only). Visibility follows the app:<slug> access-policy
  // subject; nothing configured means every signed-in user sees the app.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS applications (
      id TEXT PRIMARY KEY NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      protocol TEXT NOT NULL CHECK (protocol IN ('bookmark', 'saml', 'wsfed', 'oidc', 'swa')),
      binding TEXT,
      launch_url TEXT,
      icon_url TEXT,
      icon_key TEXT,
      category_group TEXT,
      hide_from_dashboard INTEGER NOT NULL DEFAULT 0 CHECK (hide_from_dashboard IN (0, 1)),
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_provisioning_targets (
    slug TEXT PRIMARY KEY NOT NULL,
    base_url TEXT NOT NULL,
    sealed_token TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    last_test_at TEXT, last_test_ok INTEGER, last_sync_at TEXT,
    sync_cursor TEXT, sync_lock INTEGER NOT NULL DEFAULT 0
  )`).run();
  // Provisioning sync leases also upgrade targets created by older deployments.
  try { await env.DB.prepare("ALTER TABLE app_provisioning_targets ADD COLUMN sync_lock_owner TEXT").run(); } catch { /* already present */ }
  try { await env.DB.prepare("ALTER TABLE app_provisioning_targets ADD COLUMN sync_lock_at TEXT").run(); } catch { /* already present */ }
  await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS app_provisioning_delete
    AFTER DELETE ON applications BEGIN
      DELETE FROM app_provisioning_targets WHERE slug = OLD.slug;
    END`).run();
  // The uploaded-icon key column was added after the registry shipped:
  // in-place ALTER for deployed databases.
  try {
    await env.DB.prepare("ALTER TABLE applications ADD COLUMN icon_key").run();
  } catch {
    // Column already present.
  }
  // Account invitations: opaque single-use join tokens created by the admin
  // surface and redeemed by a signed-in user (see docs/design/multi-accounts.md).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_invitations (
      token TEXT PRIMARY KEY NOT NULL,
      account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    )`,
  ).run();
  const invitationColumns = await env.DB.prepare("PRAGMA table_info(account_invitations)").all<{ name: string }>();
  for (const name of ["id", "revoked_at"]) {
    if (!invitationColumns.results.some((column) => column.name === name)) {
      try { await env.DB.prepare(`ALTER TABLE account_invitations ADD COLUMN ${name} TEXT`).run(); }
      catch (error) {
        if (!(error instanceof Error) || !error.message.includes("duplicate column")) throw error;
      }
    }
  }
  await env.DB.prepare(`UPDATE account_invitations SET id = lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', (random() & 3) + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))) WHERE id IS NULL`).run();
  await env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS account_invitations_id_idx ON account_invitations (id)").run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_invitations_expiry_idx ON account_invitations (expires_at)",
  ).run();
  // Account invitations: explicit operator-decided email delivery, tracked on
  // the row (in-place columns for deployed databases).
  try {
    await env.DB.prepare("ALTER TABLE account_invitations ADD COLUMN deliver_to TEXT").run();
  } catch {
    // Column already present.
  }
  try {
    await env.DB.prepare("ALTER TABLE account_invitations ADD COLUMN delivered_at TEXT").run();
  } catch {
    // Column already present.
  }
  // Custom object attributes: one flat JSON object per (object_type, object_id)
  // (see docs/design/object-attributes.md).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS object_attributes (
      object_type TEXT NOT NULL CHECK (object_type IN ('user', 'group', 'account')),
      object_id TEXT NOT NULL,
      attributes TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (object_type, object_id)
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS session_mfa_proofs_time_idx ON session_mfa_proofs (verified_at)",
  ).run();
  // Account Lockdown (docs/security/account-lockdown.md): one row per lockdown
  // action, including the recorded reason; a lifted row keeps history.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_lockdowns (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      actor_user_id TEXT NOT NULL,
      source TEXT NOT NULL CHECK (source IN ('admin', 'self_service')),
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      lifted_at TEXT,
      lifted_by TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_lockdowns_user_idx ON account_lockdowns (user_id, created_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_lockdowns_active_idx ON account_lockdowns (user_id) WHERE lifted_at IS NULL",
  ).run();
  // Session network/GeoIP binding envelopes (docs/security/session-geo-binding.md):
  // keyed digests plus country code; the raw IP and city string are never stored.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS session_network_bindings (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      network_digest TEXT,
      asn_digest TEXT,
      country_code TEXT,
      city_digest TEXT,
      visitor_digest TEXT,
      network_level TEXT NOT NULL CHECK (network_level IN ('off', 'asn', 'asn_and_ip')),
      geoip_level TEXT NOT NULL CHECK (geoip_level IN ('off', 'country', 'country_and_city')),
      bound_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS session_network_bindings_user_idx ON session_network_bindings (user_id)",
  ).run();
  await addColumns(env, "session_network_bindings", "visitor_digest TEXT");
  // Step-up challenge requirements (docs/security/device-risk-and-trust.md):
  // sessions flagged by a risky decision must complete a second factor before
  // SSO issuance; a recorded proof satisfies the user's open challenges.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS session_step_up_requirements (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      reasons TEXT NOT NULL,
      request_path TEXT NOT NULL,
      created_at TEXT NOT NULL,
      challenge_expires_at TEXT NOT NULL,
      satisfied_at TEXT,
      satisfied_method TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS session_step_up_requirements_user_idx ON session_step_up_requirements (user_id, challenge_expires_at)",
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS step_up_passkey_challenges (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      challenge TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`,
  ).run();
  // Access requests (docs/design/access-requests.md): just-in-time application
  // access with reviewer approval and time-limited temporal grants.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_rules (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      min_reviewers INTEGER NOT NULL DEFAULT 1 CHECK (min_reviewers BETWEEN 1 AND 5),
      min_reviewers_per_group INTEGER NOT NULL DEFAULT 0 CHECK (min_reviewers_per_group IN (0, 1)),
      notify_mode TEXT NOT NULL DEFAULT 'all' CHECK (notify_mode IN ('all', 'random')),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  const requestRuleColumns = await env.DB.prepare("PRAGMA table_info(request_rules)").all<{ name: string }>();
  if (!requestRuleColumns.results.some((column) => column.name === "min_reviewers_per_group")) {
    await env.DB.prepare(
      "ALTER TABLE request_rules ADD COLUMN min_reviewers_per_group INTEGER NOT NULL DEFAULT 0 CHECK (min_reviewers_per_group IN (0, 1))",
    ).run();
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_rule_reviewers (
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      PRIMARY KEY (rule_id, user_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_rule_reviewer_groups (
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (rule_id, group_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_rule_bindings (
      id TEXT PRIMARY KEY NOT NULL,
      subject TEXT NOT NULL UNIQUE,
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      pending_expiry_seconds INTEGER NOT NULL CHECK (pending_expiry_seconds BETWEEN 60 AND 7776000),
      max_granted_expiry_seconds INTEGER NOT NULL CHECK (max_granted_expiry_seconds BETWEEN 3600 AND 2592000),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_binding_requesters (
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      PRIMARY KEY (binding_id, user_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS request_binding_requester_groups (
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (binding_id, group_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS access_requests (
      id TEXT PRIMARY KEY NOT NULL,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      justification TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'lapsed', 'revoked')),
      requested_expiry_seconds INTEGER NOT NULL,
      granted_expires_at TEXT,
      pending_expires_at TEXT NOT NULL,
      decided_at TEXT,
      decided_by TEXT,
      decision_note TEXT,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS access_requests_subject_idx ON access_requests (subject, status)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS access_requests_user_idx ON access_requests (user_id, created_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS access_requests_pending_idx ON access_requests (status, pending_expires_at) WHERE status = 'pending'",
  ).run();
  // One pending request per user and subject, enforced by the database itself.
  await env.DB.prepare(
    `CREATE UNIQUE INDEX IF NOT EXISTS access_requests_one_pending_idx
      ON access_requests (user_id, subject) WHERE status = 'pending'`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS access_request_approvals (
      request_id TEXT NOT NULL REFERENCES access_requests (id) ON DELETE CASCADE,
      reviewer_id TEXT NOT NULL,
      decision TEXT NOT NULL CHECK (decision IN ('approved', 'denied')),
      note TEXT,
      decided_at TEXT NOT NULL,
      PRIMARY KEY (request_id, reviewer_id)
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_temporal_grants (
      request_id TEXT PRIMARY KEY NOT NULL REFERENCES access_requests (id) ON DELETE CASCADE,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      approved_by TEXT NOT NULL,
      revoked_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS app_temporal_grants_user_idx ON app_temporal_grants (user_id, subject)",
  ).run();
  // When a revoked or expired grant's OIDC tokens and consent were dropped;
  // the scheduled cleanup handles expiry once per grant.
  await addColumns(env, "app_temporal_grants", "access_withdrawn_at TEXT");
  // Independent audit backup watermark (docs/security/audit-backup.md): the
  // contiguous log position already exported to the R2 object store.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS audit_backup_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      log_pos INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  // Keyed audit checkpoints (src/audit/checkpoints.ts): an HMAC over each
  // sealed range of finalized rows, chained to the previous checkpoint. The
  // seq primary key keeps two sealers from forking the chain.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS audit_checkpoints (
      seq INTEGER PRIMARY KEY NOT NULL,
      start_pos INTEGER NOT NULL,
      end_pos INTEGER NOT NULL,
      range_hash TEXT NOT NULL,
      prev_mac TEXT,
      created_at TEXT NOT NULL,
      mac TEXT NOT NULL
    )`,
  ).run();
  // The abandoned-event sweep reads only still-open rows.
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS audit_events_started_idx ON audit_events (occurred_at) WHERE outcome = 'started'",
  ).run();
  // Admin-issued one-time account recovery tokens (docs/security/account-lockdown.md):
  // only the HMAC digest of the token is stored; redemption resets the password
  // and lifts the active lockdown in one statement batch.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_recovery_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      token_digest TEXT NOT NULL UNIQUE,
      lockdown_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_recovery_tokens_expiry_idx ON account_recovery_tokens (expires_at)",
  ).run();
  // Authentik-benchmarked policy framework (docs/design/authentik-policies.md).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL CHECK (type IN ('expression', 'password', 'password_expiry', 'password_uniqueness', 'reputation', 'geoip', 'event_matcher')),
      config TEXT NOT NULL DEFAULT '{}',
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      execution_logging INTEGER NOT NULL DEFAULT 0 CHECK (execution_logging IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS policy_bindings (
      id TEXT PRIMARY KEY NOT NULL,
      target TEXT NOT NULL CHECK (target IN ('application', 'login', 'password_entry', 'user_write', 'notification_rule')),
      target_ref TEXT NOT NULL,
      policy_id TEXT REFERENCES policies (id) ON DELETE CASCADE,
      bind_user_id TEXT,
      bind_group_id TEXT REFERENCES directory_groups (id) ON DELETE CASCADE,
      order_index INTEGER NOT NULL DEFAULT 0,
      mode TEXT NOT NULL DEFAULT 'all' CHECK (mode IN ('all', 'any')),
      negate INTEGER NOT NULL DEFAULT 0 CHECK (negate IN (0, 1)),
      failure_result TEXT NOT NULL DEFAULT 'fail' CHECK (failure_result IN ('fail', 'pass')),
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      CHECK (
        (CASE WHEN policy_id IS NULL THEN 0 ELSE 1 END)
        + (CASE WHEN bind_user_id IS NULL THEN 0 ELSE 1 END)
        + (CASE WHEN bind_group_id IS NULL THEN 0 ELSE 1 END) = 1
      )
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS policy_bindings_target_idx ON policy_bindings (target, target_ref, order_index)",
  ).run();
  // Password policy family (docs/design/authentik-policies.md).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS password_meta (
      user_id TEXT PRIMARY KEY NOT NULL,
      changed_at TEXT NOT NULL,
      unusable INTEGER NOT NULL DEFAULT 0 CHECK (unusable IN (0, 1))
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS password_history (
      user_id TEXT NOT NULL,
      salt TEXT NOT NULL,
      digest TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
   await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS password_history_user_idx ON password_history (user_id, created_at)",
  ).run();
  // Extended OAuth grants (docs/design/device-flow.md, docs/design/ciba.md).
  // Device codes and auth_req_ids are only ever stored hashed; user codes are
  // the low-entropy surface a human types, so they are stored verbatim to be
  // enumerable by the approval page.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS oauth_device_grants (
      device_code_hash TEXT PRIMARY KEY NOT NULL,
      user_code TEXT NOT NULL UNIQUE,
      client_id TEXT NOT NULL,
      scopes TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
      user_id TEXT,
      session_id TEXT,
      interval_seconds INTEGER NOT NULL DEFAULT 5,
      last_poll_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS oauth_device_grants_expiry_idx ON oauth_device_grants (expires_at)",
  ).run();
  await addColumns(env, "oauth_device_grants", "approval_mfa_method TEXT", "request_context TEXT");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS oauth_ciba_requests (
      auth_req_id_hash TEXT PRIMARY KEY NOT NULL,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      scopes TEXT NOT NULL,
      binding_message TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
      session_id TEXT,
      interval_seconds INTEGER NOT NULL DEFAULT 5,
      last_poll_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
  ).run();
  // The number the app shows; the three the approval page offers (it and two decoys, unmarked, in the order
  // shown); the approval device that approved. A request without the number or the choices cannot be approved.
  // Nullable, so that a release that does not know them keeps writing rows.
  // deliveries: which approval devices were told, and how (src/mfa/approval-delivery.ts); for the owner's page only.
  await addColumns(env, "oauth_ciba_requests", "verification_number TEXT", "approval_mfa_method TEXT", "number_options TEXT", "approved_device_id TEXT", "deliveries TEXT", "approval_verified_at INTEGER", "opening_mfa_method TEXT");
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS oauth_ciba_requests_expiry_idx ON oauth_ciba_requests (expires_at)",
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS oauth_ciba_requests_user_idx ON oauth_ciba_requests (user_id)",
  ).run();
  // Reputation ledger (authentik reputation policies): login outcomes move the
  // score of a client IP or username toward or away from the threshold.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS reputation_scores (
      kind TEXT NOT NULL CHECK (kind IN ('ip', 'username')),
      identifier TEXT NOT NULL,
      score INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (kind, identifier)
    )`,
  ).run();
  // Admin-controlled runtime settings (see src/settings/registry.ts). Only keys
  // defined in the registry are ever read.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY NOT NULL,
      value TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  // Account activation links (first password setup; see
  // docs/design/account-activation.md). Only keyed digests are stored.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS account_activation_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      token_digest TEXT NOT NULL UNIQUE,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      delivered_to TEXT,
      delivered_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS account_activation_tokens_user_idx ON account_activation_tokens (user_id)",
  ).run();
  // "Sign out everywhere" links in risky sign-in alerts (src/security/sign-out-link.ts). Only digests are stored.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS sign_out_links (
      token_digest TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS sign_out_links_expiry_idx ON sign_out_links (expires_at)",
  ).run();
  // The text message's short code for the same incident, as a keyed digest. Null for a mail-only link.
  await addColumns(env, "sign_out_links", "short_digest TEXT");
  await env.DB.prepare(
    "CREATE UNIQUE INDEX IF NOT EXISTS sign_out_links_short_idx ON sign_out_links (short_digest)",
  ).run();
  // Administrator-kept profile fields (title, department, ...), as one JSON object.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS user_profiles (
      user_id TEXT PRIMARY KEY NOT NULL,
      data TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  // Per-user notifications (the bell in the portal).
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS user_notifications (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      link TEXT,
      created_at TEXT NOT NULL,
      read_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS user_notifications_user_idx ON user_notifications (user_id, created_at)",
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS user_notifications_read_idx ON user_notifications (read_at)").run();
  // A user's own successful sign-ins: when, from where, on what device.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS login_history (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      occurred_at TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      country TEXT,
      region TEXT,
      city TEXT,
      method TEXT,
      session_token_hash TEXT,
      visitor_digest TEXT
    )`,
  ).run();
  const loginHistoryColumns = await env.DB.prepare("PRAGMA table_info(login_history)").all<{ name: string }>();
  if (!loginHistoryColumns.results.some((column) => column.name === "session_token_hash")) {
    await env.DB.prepare("ALTER TABLE login_history ADD COLUMN session_token_hash TEXT").run();
  }
  if (!loginHistoryColumns.results.some((column) => column.name === "visitor_digest")) {
    await env.DB.prepare("ALTER TABLE login_history ADD COLUMN visitor_digest TEXT").run();
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS login_history_user_idx ON login_history (user_id, occurred_at)",
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS login_history_occurred_idx ON login_history (occurred_at)").run();
  // The browser a sign-in came from, as a digest scoped to the account (src/security/browser-device.ts),
  // beside the sign-in and its session. Nullable: an earlier release keeps writing both without it.
  await addColumns(env, "login_history", "browser_digest TEXT");
  await env.DB.batch([
    env.DB.prepare("CREATE INDEX IF NOT EXISTS login_history_actor_session_idx ON login_history (user_id, session_token_hash, occurred_at) WHERE session_token_hash IS NOT NULL"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS login_history_actor_browser_idx ON login_history (user_id, browser_digest, occurred_at) WHERE browser_digest IS NOT NULL"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS login_history_actor_ip_idx ON login_history (user_id, ip, occurred_at) WHERE ip IS NOT NULL"),
  ]);
  const sessionTable = await env.DB.prepare(`SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = 'session'`).first();
  if (sessionTable) {
    await addColumns(env, '"session"', "browserDigest TEXT");
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS session_browser_idx ON "session" ("userId", "browserDigest")').run();
  }
  const sessionColumns = sessionTable && (await env.DB.prepare('PRAGMA table_info("session")').all<{ name: string }>()).results;
  if (sessionColumns && sessionColumns.some(column => column.name === "expiresAt")) {
    await addColumns(env, '"session"', "trustedDeviceId TEXT", "untrustedExpiresAt TEXT", "appSession INTEGER",
      "lastUsedAt TEXT", "idleMs INTEGER", "absoluteExpiresAt TEXT", "trustedIdleMs INTEGER", "trustedAbsoluteExpiresAt TEXT",
      "lifetimeTrustDeviceId TEXT");
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS session_trust_idx ON "session" (trustedDeviceId) WHERE trustedDeviceId IS NOT NULL').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS session_lifetime_trust_idx ON "session" (lifetimeTrustDeviceId) WHERE lifetimeTrustDeviceId IS NOT NULL').run();
    // Preserve the fixed-lifetime behavior of existing sessions and the earlier Worker.
    const restore = `UPDATE "session" SET expiresAt = untrustedExpiresAt, trustedDeviceId = NULL
      WHERE trustedDeviceId = OLD.id AND userId = OLD.user_id;`;
    await env.DB.batch([
      env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_trust_delete AFTER DELETE ON trusted_devices
        BEGIN ${restore} END`),
      env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_trust_revoke AFTER UPDATE OF revoked_at, expires_at, id ON trusted_devices
        WHEN NEW.revoked_at IS NOT NULL OR NEW.expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')
          OR (NEW.id <> OLD.id AND (OLD.revoked_at IS NOT NULL OR OLD.expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')))
        BEGIN ${restore} END`),
      env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_trust_cap AFTER UPDATE OF expires_at, id ON trusted_devices
        WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NULL
          AND min(OLD.expires_at, NEW.expires_at) > strftime('%Y-%m-%dT%H:%M:%fZ','now')
        BEGIN UPDATE "session" SET expiresAt = max(untrustedExpiresAt, min(expiresAt, NEW.expires_at)),
          trustedDeviceId = CASE WHEN NEW.expires_at <= untrustedExpiresAt THEN NULL ELSE NEW.id END
          WHERE trustedDeviceId = OLD.id AND userId = OLD.user_id; END`),
    ]);
    for (const [name, operation] of [["insert", "INSERT"], ["rotate", "UPDATE OF trustedDeviceId"]] as const) {
      await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_trust_${name} AFTER ${operation} ON "session"
        WHEN NEW.trustedDeviceId IS NOT NULL AND NOT EXISTS (SELECT 1 FROM trusted_devices
          WHERE id = NEW.trustedDeviceId AND user_id = NEW.userId AND revoked_at IS NULL AND expires_at >= NEW.expiresAt)
        BEGIN UPDATE "session" SET expiresAt = untrustedExpiresAt, trustedDeviceId = NULL WHERE id = NEW.id; END`).run();
    }
    await installSessionLifetimeTriggers(env);
  }
  // Existing grants keep their old cap. Existing session rows keep their fixed deadline.
  const trustedIdleMs = sessionPolicy(env).trustedIdleDays * DAY_MS;
  await env.DB.prepare(`UPDATE trusted_devices SET idle_ms = ?1, absolute_expires_at = expires_at,
    expires_at = coalesce(${idleExpiry("last_seen_at", "?1", "expires_at")}, expires_at)
    WHERE absolute_expires_at IS NULL`).bind(trustedIdleMs).run();
  // "I do not recognise this sign-in": a user's report to the administrators.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS suspicious_reports (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      login_id TEXT,
      summary TEXT NOT NULL,
      created_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
      handled_by TEXT,
      handled_at TEXT
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS suspicious_reports_status_idx ON suspicious_reports (status, created_at)",
  ).run();
  // Named places a sign-in may be limited to (a centre and a radius), the single
  // policy row that says how they are used, and short-lived proofs that this
  // browser reported a position inside one of them.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS location_places (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      latitude REAL NOT NULL,
      longitude REAL NOT NULL,
      radius_m INTEGER NOT NULL,
      allowed_cidrs TEXT NOT NULL DEFAULT '[]',
      allowed_asns TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await addColumns(env, "location_places", "allowed_cidrs TEXT NOT NULL DEFAULT '[]'", "allowed_asns TEXT NOT NULL DEFAULT '[]'");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS location_policy (
      id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
      mode TEXT NOT NULL CHECK (mode IN ('off', 'observe', 'enforce')),
      signal TEXT NOT NULL CHECK (signal IN ('network', 'browser', 'network_or_browser')),
      network_margin_km INTEGER NOT NULL,
      max_accuracy_m INTEGER NOT NULL,
      corroboration_km INTEGER NOT NULL DEFAULT 40,
      exempt_groups TEXT NOT NULL DEFAULT '[]',
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await addColumns(env, "location_policy", "corroboration_km INTEGER NOT NULL DEFAULT 40");
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS location_proofs (
      token_hash TEXT PRIMARY KEY NOT NULL,
      place_id TEXT NOT NULL,
      distance_m INTEGER NOT NULL,
      accuracy_m INTEGER NOT NULL,
      client_ip TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS location_proofs_ip_idx ON location_proofs (client_ip, created_at)",
  ).run();
  // A proof minted inside a signed-in session belongs to that account only
  // (added in place for existing databases).
  await addColumns(env, "location_proofs", "user_id TEXT");
  await ensureLocationProofChallengeSchema(env);
  // How e-mail and SMS leave this system, chosen by an administrator. Secrets
  // are sealed; this row replaces the matching deployment variables.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS delivery_settings (
      kind TEXT PRIMARY KEY NOT NULL CHECK (kind IN ('email', 'sms')),
      provider TEXT NOT NULL,
      config TEXT NOT NULL,
      secrets TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  // A code sent to a person's own phone number to prove it is theirs: one open
  // code per user, kept as a keyed hash or a provider verification ID.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS phone_verifications (
      user_id TEXT PRIMARY KEY NOT NULL,
      phone TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      sent_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      window_start TEXT NOT NULL,
      sends_in_window INTEGER NOT NULL DEFAULT 1
    )`,
  ).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS location_group_rules (
    group_id TEXT PRIMARY KEY NOT NULL, place_ids TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS location_app_rules (
    subject TEXT PRIMARY KEY NOT NULL, place_ids TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'enforce'))
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS notification_preferences (
    user_id TEXT NOT NULL, category TEXT NOT NULL, enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL, PRIMARY KEY (user_id, category)
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_entitlements (
    id TEXT PRIMARY KEY NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    key TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    UNIQUE(application_id, key)
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_entitlement_groups (
    entitlement_id TEXT NOT NULL REFERENCES app_entitlements(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(entitlement_id, group_id)
  )`).run();
  await ensureScimGroupSyncSchema(env);
  // The lazy SCIM setup ignores ALTER errors. A migration must catch a missing column.
  await env.DB.prepare("SELECT sync_groups FROM app_provisioning_targets LIMIT 0").all();
  await ensureFederationSchema(env);
  await ensurePushMfaSchema(env);
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mfa_push_pairings (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, pc_hash TEXT NOT NULL,
      app_hash TEXT, phone_kind TEXT, phone_os TEXT, phone_json TEXT,
      app_jwk TEXT, app_thumbprint TEXT,
      state TEXT NOT NULL, expires_at INTEGER NOT NULL, round_expires_at INTEGER, finish_expires_at INTEGER,
      attempt INTEGER NOT NULL DEFAULT 1, round INTEGER NOT NULL DEFAULT 1, code TEXT, reason TEXT
    )`),
    env.DB.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS mfa_push_pairings_live ON mfa_push_pairings(user_id)
      WHERE state IN ('waiting_phone', 'position', 'ready', 'reading', 'verified')`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS mfa_push_pairings_expires ON mfa_push_pairings(expires_at)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS mfa_push_pairings_owner ON mfa_push_pairings(user_id, expires_at)`),
  ]);
  // Existing pairings started with the optical protocol. New starts always choose their mode explicitly.
  await addColumns(env, "mfa_push_pairings", "mode TEXT NOT NULL DEFAULT 'colour' CHECK (mode IN ('qr', 'colour'))");
  await addColumns(env, "mfa_push_challenges", "app_opening_id TEXT", "deliveries TEXT");
  // How an approval device is told (src/mfa/approval-delivery.ts). push_endpoint is from the first version of the
  // table; the subscription's keys and the kind of device come with it. All nullable: older code leaves them unset.
  // device_os/device_browser/device_standalone: where its key lives, so a page that cannot approve says where to open.
  await addColumns(env, "mfa_push_devices", "push_endpoint TEXT", "push_p256dh TEXT", "push_auth TEXT", "push_saved_at TEXT",
    "device_kind TEXT CHECK (device_kind IS NULL OR device_kind IN ('phone', 'tablet', 'computer'))",
    "device_os TEXT", "device_browser TEXT", "device_standalone INTEGER");
  // Names were once given " (홈 화면)" for the installed app; the model alone is the name now.
  await env.DB.prepare("UPDATE mfa_push_devices SET label = substr(label, 1, length(label) - length(' (홈 화면)')) WHERE label LIKE '% (홈 화면)'").run();
  await ensureX509Schema(env);
  await ensureAdvancedOidcSchema(env);
  await ensureJwtBearerSchema(env);
  await ensureCustomAuthServersSchema(env);
  await ensureSamlExtendedSchema(env);
  await ensureSwaVaultSchema(env);
  await ensureInboundSamlFederationSchema(env);
  await ensureConnectorsSchema(env);
  await ensureScimOauthSchema(env);
  await ensureOppSchema(env);
  await ensureGroupRulesSchema(env);
  await ensureIgaSchema(env);
  await ensureDevicePostureSchema(env);
  await ensureDbscSchema(env);
  await ensureRegistrationSchema(env);
  await ensureDelegatedRbacSchema(env);
  await ensureHooksWorkflowsSchema(env);
  await ensureSiemSchema(env);
  await ensureAccessGatewaySchema(env);
  await addColumns(env, "access_gateway_apps", "mfa_methods TEXT NOT NULL DEFAULT ''", `mfa_max_age_seconds INTEGER
    CHECK (mfa_max_age_seconds IS NULL OR mfa_max_age_seconds = 0 OR
      (typeof(mfa_max_age_seconds) = 'integer' AND mfa_max_age_seconds BETWEEN 60 AND 86400))`);
  await ensurePamSchema(env);
  // What the outside IP information service said about sign-in addresses (src/network/ip-intel.ts).
  await ensureIpIntelSchema(env);
  await ensureOAuth1Tables(env.DB);
  await ensureAppActivitySchema(env);
  // Last: the ban triggers name tables created above.
  await ensureAccountLifecycleGuards(env);
  await addColumns(env, "phone_verifications", "change_session TEXT", "previous_phone TEXT", "previous_verified INTEGER");
  await ensureProfileChangeSchema(env);
}
