import type { Env } from "../env";
import { sessionIdleDeadlines, sqliteNow } from "../security/session-policy";

export async function installSessionLifetimeTriggers(env: Env): Promise<void> {
  const { fallback, effective } = sessionIdleDeadlines("lastUsedAt", sqliteNow);
  const recalculate = `UPDATE "session" SET untrustedExpiresAt = ${fallback}, expiresAt = ${effective}`;
  const restore = `UPDATE "session" SET lifetimeTrustDeviceId = NULL
    WHERE lifetimeTrustDeviceId = OLD.id AND userId = OLD.user_id;`;

  // The original trust column stays with fixed-duration rows so the previous
  // Worker can still use its own triggers during a schema-first rollout.
  await env.DB.batch([
    env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_lifetime_trust_delete AFTER DELETE ON trusted_devices
      BEGIN ${restore} END`),
    env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_lifetime_trust_end AFTER UPDATE OF revoked_at, expires_at, id ON trusted_devices
      WHEN NEW.revoked_at IS NOT NULL OR NEW.expires_at <= ${sqliteNow} OR NEW.id <> OLD.id
      BEGIN ${restore} END`),
    env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS session_lifetime_trust_expiry AFTER UPDATE OF expires_at ON trusted_devices
      WHEN NEW.id = OLD.id AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NULL AND NEW.expires_at > ${sqliteNow}
        AND NEW.expires_at <> OLD.expires_at
      BEGIN
        ${recalculate} WHERE lifetimeTrustDeviceId = NEW.id AND userId = NEW.user_id
          AND expiresAt > ${sqliteNow}
          AND ${effective} <> expiresAt;
      END`),
    ...(["INSERT", "UPDATE OF appSession, lifetimeTrustDeviceId"] as const).map((operation, index) => env.DB.prepare(`
      CREATE TRIGGER IF NOT EXISTS session_lifetime_${index === 0 ? "insert" : "update"} AFTER ${operation} ON "session"
      BEGIN
        ${recalculate} WHERE id = NEW.id AND lastUsedAt IS NOT NULL;
      END`)),
  ]);
}
