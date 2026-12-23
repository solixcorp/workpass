import type { Env } from "../env";

export async function ensureDevicePostureSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS device_posture_providers (
      id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
      vendor TEXT NOT NULL CHECK (vendor IN ('crowdstrike','intune','jamf','kolide','custom')),
      webhook_secret_hash TEXT NOT NULL, max_report_age_seconds INTEGER NOT NULL DEFAULT 86400,
      enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS device_posture_reports (
      device_serial TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES device_posture_providers(id) ON DELETE CASCADE,
      user_email TEXT NOT NULL, os_family TEXT NOT NULL CHECK (os_family IN ('macos','windows','linux','ios','android')),
      os_version TEXT NOT NULL, disk_encrypted INTEGER NOT NULL, firewall_enabled INTEGER NOT NULL,
      edr_healthy INTEGER NOT NULL, managed INTEGER NOT NULL, risk_score INTEGER NOT NULL DEFAULT 0,
      reported_at TEXT NOT NULL, expires_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS device_posture_policies (
      subject TEXT PRIMARY KEY, require_managed INTEGER NOT NULL DEFAULT 1,
      require_disk_encrypted INTEGER NOT NULL DEFAULT 1, require_edr_healthy INTEGER NOT NULL DEFAULT 0,
      allowed_os_families TEXT NOT NULL DEFAULT '[]', max_risk_score INTEGER NOT NULL DEFAULT 50,
      enforcement_mode TEXT NOT NULL DEFAULT 'enforce' CHECK (enforcement_mode IN ('observe','enforce')),
      updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_device_posture_report_email_expiry ON device_posture_reports(user_email, expires_at)"),
  ]);
}

export async function cleanupDevicePostureState(env: Env, now = new Date()): Promise<void> {
  await env.DB.prepare("DELETE FROM device_posture_reports WHERE expires_at <= ?").bind(now.toISOString()).run();
}
