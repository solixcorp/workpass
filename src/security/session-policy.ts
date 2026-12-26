import type { Env } from "../env";
import { ADMIN_REAUTH_CODE, ADMIN_REAUTH_HOURS } from "./session-trust-contract";

export const HOUR_MS = 3_600_000;
export const DAY_MS = 24 * HOUR_MS;

function choose(value: string | undefined, allowed: number[], fallback: number): number {
  const days = Number(value);
  return allowed.includes(days) ? days : fallback;
}

export function sessionPolicy(env: Env) {
  const maxDays = choose(env.SESSION_MAX_DAYS, [1, 7, 14, 30], 14);
  const trustedDays = choose(env.SESSION_TRUSTED_DAYS, [7, 14, 30, 90], 90);
  return {
    maxDays,
    idleDays: Math.min(maxDays, choose(env.SESSION_IDLE_DAYS, [1, 3, 7], 3)),
    trustedDays,
    trustedIdleDays: Math.min(trustedDays, choose(env.SESSION_TRUSTED_IDLE_DAYS, [7, 14, 30], 30)),
  };
}

export function sessionGrant(env: Env, createdAt: Date) {
  const policy = sessionPolicy(env);
  const at = createdAt.getTime();
  return {
    createdAt,
    expiresAt: new Date(at + policy.idleDays * DAY_MS),
    lastUsedAt: createdAt.toISOString(),
    idleMs: policy.idleDays * DAY_MS,
    absoluteExpiresAt: new Date(at + policy.maxDays * DAY_MS).toISOString(),
    trustedIdleMs: policy.trustedIdleDays * DAY_MS,
    trustedAbsoluteExpiresAt: new Date(at + policy.trustedDays * DAY_MS).toISOString(),
  };
}

export function trustedDeviceGrant(env: Env, now: Date) {
  const { trustedDays, trustedIdleDays } = sessionPolicy(env);
  const idleMs = trustedIdleDays * DAY_MS;
  return {
    expiresAt: new Date(now.getTime() + idleMs).toISOString(),
    absoluteExpiresAt: new Date(now.getTime() + trustedDays * DAY_MS).toISOString(),
    idleMs,
  };
}

export const sqliteNow = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";

export function administratorReauthRequired(session: { createdAt: Date }): Response | null {
  const createdAt = session.createdAt instanceof Date ? session.createdAt.getTime() : Number.NaN;
  if (Number.isFinite(createdAt) && Date.now() - createdAt <= ADMIN_REAUTH_HOURS * HOUR_MS) return null;
  return Response.json({ error: "관리자 기능을 사용하려면 다시 로그인해 주세요.", code: ADMIN_REAUTH_CODE }, { status: 403 });
}

// Better Auth dates are ISO text. Some older rows store milliseconds.
export const liveSessionAt = `CASE WHEN typeof(s.expiresAt) IN ('integer','real')
  THEN s.expiresAt > ?3 ELSE s.expiresAt > ?2 END`;

export function idleExpiry(lastUse: string, idleMs: string, absoluteExpiry: string): string {
  return `min(${absoluteExpiry}, strftime('%Y-%m-%dT%H:%M:%fZ', ${lastUse}, '+' || (${idleMs} / 1000) || ' seconds'))`;
}

export function sessionIdleDeadlines(lastUse: string, now: string) {
  const ordinary = idleExpiry(lastUse, "idleMs", "absoluteExpiresAt");
  const enhanced = idleExpiry(lastUse, "trustedIdleMs", "trustedAbsoluteExpiresAt");
  const fallback = `CASE WHEN appSession = 1 THEN max(${ordinary}, ${enhanced}) ELSE ${ordinary} END`;
  const trust = `(SELECT expires_at FROM trusted_devices WHERE id = "session".lifetimeTrustDeviceId
    AND user_id = "session".userId AND revoked_at IS NULL AND expires_at > ${now})`;
  return { fallback, effective: `max(${fallback}, coalesce(min(${enhanced}, ${trust}), ${fallback}))` };
}
