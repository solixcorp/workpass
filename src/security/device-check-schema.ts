import type { Env } from "../env";

/**
 * Our own record of the device checks, beside Fingerprint's (docs/security/device-risk-and-trust.md,
 * "Our own record and usage"). Additive only: new tables and a trigger, so a release that does not know
 * them keeps running on the same schema.
 */
export async function ensureDeviceCheckTables(env: Env): Promise<void> {
  // One verified identification tied to a proven credential, as normalised signals. Not provided is NULL.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS device_check_signals (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      login_id TEXT,
      session_token_hash TEXT,
      source TEXT NOT NULL CHECK (source IN ('fingerprint', 'open_source')),
      action TEXT NOT NULL,
      checked_at TEXT NOT NULL,
      verdict TEXT,
      reasons TEXT NOT NULL DEFAULT '[]',
      completed INTEGER NOT NULL DEFAULT 0,
      visitor_digest TEXT,
      open_digest TEXT,
      network_digest TEXT,
      request_digest TEXT,
      confidence REAL,
      visitor_found INTEGER,
      first_seen_at TEXT,
      last_seen_at TEXT,
      vpn INTEGER,
      vpn_confidence TEXT,
      vpn_origin_timezone TEXT,
      vpn_origin_country TEXT,
      vpn_origin_country_confidence TEXT,
      vpn_methods TEXT,
      proxy INTEGER,
      proxy_confidence TEXT,
      proxy_type TEXT,
      proxy_provider TEXT,
      tampering INTEGER,
      tampering_confidence TEXT,
      tampering_anomaly REAL,
      anti_detect_browser INTEGER,
      developer_tools INTEGER,
      suspect_score INTEGER,
      high_activity INTEGER,
      tor_node INTEGER,
      attack_source INTEGER,
      email_spam INTEGER,
      datacenter INTEGER,
      asn TEXT,
      asn_name TEXT,
      bot TEXT,
      incognito INTEGER,
      virtual_machine INTEGER,
      rare_device INTEGER,
      privacy_settings INTEGER,
      velocity TEXT,
      country_code TEXT,
      country_name TEXT,
      region_name TEXT,
      city_name TEXT,
      timezone TEXT,
      latitude REAL,
      longitude REAL,
      accuracy_km INTEGER,
      browser_name TEXT,
      browser_version TEXT,
      os_name TEXT,
      os_version TEXT,
      device_name TEXT
    )`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_user_idx ON device_check_signals (user_id, checked_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_time_idx ON device_check_signals (checked_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_login_idx ON device_check_signals (login_id)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_session_idx ON device_check_signals (session_token_hash, checked_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_visitor_idx ON device_check_signals (visitor_digest)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_signals_open_idx ON device_check_signals (user_id, open_digest)").run();
  // Identifications per usage month: what we counted, what the browser said Fingerprint refused, and the warnings.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS device_check_months (
      cycle TEXT PRIMARY KEY NOT NULL,
      identifications INTEGER NOT NULL DEFAULT 0,
      refused_quota INTEGER NOT NULL DEFAULT 0,
      refused_rate INTEGER NOT NULL DEFAULT 0,
      refused_at TEXT,
      hint_notified_at TEXT,
      warned_80_at TEXT,
      warned_100_at TEXT,
      fallback_by TEXT,
      fallback_at TEXT
    )`,
  ).run();
  // An event is counted once, however often it is sent. Kept two days; an event older than ten minutes is refused anyway.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS device_check_seen_events (
      event_id TEXT PRIMARY KEY NOT NULL,
      seen_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS device_check_seen_events_time_idx ON device_check_seen_events (seen_at)").run();
  // A removed account takes its record along, whichever way it is removed.
  const users = await env.DB.prepare(`SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = 'user'`).first();
  if (users) {
    await env.DB.prepare(
      `CREATE TRIGGER IF NOT EXISTS device_check_signals_user_removed
       AFTER DELETE ON "user"
       BEGIN
         DELETE FROM device_check_signals WHERE user_id = OLD.id;
       END`,
    ).run();
  }
}
