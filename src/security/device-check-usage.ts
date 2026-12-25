/**
 * Our own count of Fingerprint identifications per usage month, and the
 * fallback that takes over once the plan's monthly allowance is used up
 * (docs/security/device-risk-and-trust.md, "Our own record and usage").
 *
 * The count is ours: one per event id the server verified, however often that
 * id is sent. Fingerprint bills every identification that returns an event id,
 * also those a browser made and never sent here, so its dashboard is the exact
 * figure. A self-serve plan's month runs from its billing date (Fingerprint
 * billing docs; only Enterprise counts calendar months), so the start day is a
 * setting, read in UTC.
 *
 * Only the server's own count, or an administrator for the rest of the month,
 * turns the fallback on. A browser that says Fingerprint refused it for quota
 * is recorded as a hint and nothing more: whoever wants to skip the check
 * would claim exactly that.
 */

import type { Env } from "../env";
import { notifyAdmins } from "../users/notifications";
import { fingerprintMode } from "./fingerprint";

export const DEFAULT_MONTHLY_LIMIT = 1000;
const WARNINGS = [100, 80] as const;
const SEEN_FOR_MS = 2 * 24 * 60 * 60 * 1000;

function setting(env: Env, name: "FINGERPRINT_MONTHLY_LIMIT" | "FINGERPRINT_BILLING_DAY", min: number, max: number, fallback: number): number {
  const raw = env[name]?.trim();
  const value = raw ? Number(raw) : Number.NaN;
  return Number.isInteger(value) && value >= min && value <= max ? value : fallback;
}

export const monthlyLimit = (env: Env) => setting(env, "FINGERPRINT_MONTHLY_LIMIT", 1, 100_000_000, DEFAULT_MONTHLY_LIMIT);
export const billingDay = (env: Env) => setting(env, "FINGERPRINT_BILLING_DAY", 1, 28, 1);

export interface UsageCycle {
  /** The day this usage month began, `YYYY-MM-DD` in UTC; the key it is counted under. */
  cycle: string;
  startsAt: Date;
  endsAt: Date;
}

export function usageCycle(env: Env, now = new Date()): UsageCycle {
  const day = billingDay(env);
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth() - (now.getUTCDate() < day ? 1 : 0);
  const startsAt = new Date(Date.UTC(year, month, day));
  const endsAt = new Date(Date.UTC(startsAt.getUTCFullYear(), startsAt.getUTCMonth() + 1, day));
  return { cycle: startsAt.toISOString().slice(0, 10), startsAt, endsAt };
}

interface MonthRow {
  identifications: number;
  refused_quota: number;
  refused_rate: number;
  refused_at: string | null;
  warned_80_at: string | null;
  warned_100_at: string | null;
  fallback_by: string | null;
  fallback_at: string | null;
}

async function monthRow(env: Env, cycle: string): Promise<MonthRow | null> {
  return env.DB.prepare(
    `SELECT identifications, refused_quota, refused_rate, refused_at, warned_80_at, warned_100_at, fallback_by, fallback_at
     FROM device_check_months WHERE cycle = ?`,
  ).bind(cycle).first<MonthRow>();
}

const share = (used: number, limit: number) => Math.floor((used * 100) / limit);

/** One verified event, counted once in the month of its timestamp. Never throws. */
export async function countIdentification(env: Env, eventId: string, at = Date.now()): Promise<void> {
  try {
    const now = new Date();
    const seen = await env.DB.prepare("INSERT OR IGNORE INTO device_check_seen_events (event_id, seen_at) VALUES (?, ?)")
      .bind(eventId.slice(0, 160), now.toISOString()).run();
    if (seen.meta.changes !== 1) return;
    const { cycle } = usageCycle(env, new Date(Math.min(at, now.getTime())));
    const row = await env.DB.prepare(
      `INSERT INTO device_check_months (cycle, identifications) VALUES (?, 1)
       ON CONFLICT(cycle) DO UPDATE SET identifications = identifications + 1
       RETURNING identifications`,
    ).bind(cycle).first<{ identifications: number }>();
    if (row) await warnAdministrators(env, cycle, row.identifications);
  } catch {
    // A count that cannot be kept never stands in the way of a sign-in.
  }
}

/** Each warning once per month, the higher one first; the lower is then marked as given. */
async function warnAdministrators(env: Env, cycle: string, used: number): Promise<void> {
  const limit = monthlyLimit(env);
  const percent = share(used, limit);
  for (const step of WARNINGS) {
    if (percent < step) continue;
    const marked = await env.DB.prepare(`UPDATE device_check_months SET warned_${step}_at = ? WHERE cycle = ? AND warned_${step}_at IS NULL`)
      .bind(new Date().toISOString(), cycle).run();
    if (marked.meta.changes !== 1) return;
    if (step === 100) {
      await env.DB.prepare("UPDATE device_check_months SET warned_80_at = COALESCE(warned_80_at, ?) WHERE cycle = ?")
        .bind(new Date().toISOString(), cycle).run();
    }
    await notifyAdmins(env, step === 100
      ? { kind: "device_check_quota", title: "이번 달 기기 확인 한도를 다 썼어요", body: `우리 집계로 ${used.toLocaleString("ko-KR")} / ${limit.toLocaleString("ko-KR")}회예요. 다음 달이 시작될 때까지 무료 공개 버전으로 기기를 확인해요. VPN, 프록시 같은 신호는 그때까지 알 수 없어요.`, link: "/admin" }
      : { kind: "device_check_quota", title: "이번 달 기기 확인을 80% 썼어요", body: `우리 집계로 ${used.toLocaleString("ko-KR")} / ${limit.toLocaleString("ko-KR")}회예요. 정확한 수는 Fingerprint 대시보드에서 볼 수 있어요.`, link: "/admin" });
    return;
  }
}

export type RefusalKind = "quota" | "rate";

/**
 * The agent's error codes that mean Fingerprint would not identify for plan or rate
 * reasons (@fingerprint/agent 4.x). Which one the Free plan returns once its month
 * is used up is not documented; every plan-related code is taken as quota.
 */
export const QUOTA_CODES = new Set(["subscription_not_active", "subscription_restricted", "subscription_not_found", "environment_restricted"]);
export const RATE_CODES = new Set(["too_many_requests"]);

/** What a browser said Fingerprint refused. A hint for the administrators; it never switches the fallback on. */
export async function recordRefusal(env: Env, kind: RefusalKind): Promise<void> {
  const now = new Date();
  const { cycle } = usageCycle(env, now);
  const column = kind === "quota" ? "refused_quota" : "refused_rate";
  const row = await env.DB.prepare(
    `INSERT INTO device_check_months (cycle, ${column}, refused_at) VALUES (?, 1, ?)
     ON CONFLICT(cycle) DO UPDATE SET ${column} = ${column} + 1, refused_at = excluded.refused_at
     RETURNING identifications`,
  ).bind(cycle, now.toISOString()).first<{ identifications: number }>();
  if (kind !== "quota" || !row || row.identifications >= monthlyLimit(env)) return;
  const told = await env.DB.prepare("UPDATE device_check_months SET hint_notified_at = ? WHERE cycle = ? AND hint_notified_at IS NULL")
    .bind(now.toISOString(), cycle).run();
  if (told.meta.changes === 1) {
    await notifyAdmins(env, {
      kind: "device_check_quota",
      title: "Fingerprint가 한도를 이유로 기기 확인을 거절했어요",
      body: `우리 집계는 아직 ${row.identifications.toLocaleString("ko-KR")}회예요. 공개 키가 다른 곳에서 쓰였을 수 있어요. Fingerprint 대시보드에서 사용량과 요청 필터를 확인하세요. 필요하면 설정에서 이번 달만 무료 공개 버전으로 바꿀 수 있어요.`,
      link: "/admin/settings?section=advanced",
    });
  }
}

export interface FallbackState {
  active: boolean;
  /** `limit`: our count reached the plan's allowance; `manual`: an administrator switched it on for this month. */
  reason: "limit" | "manual" | null;
}

/** Whether this month's device checks use the open-source library. The server decides, never the browser. */
export async function fallbackState(env: Env, now = new Date()): Promise<FallbackState> {
  if (fingerprintMode(env) === "disabled") return { active: false, reason: null };
  const row = await monthRow(env, usageCycle(env, now).cycle).catch(() => null);
  if (!row) return { active: false, reason: null };
  if (row.identifications >= monthlyLimit(env)) return { active: true, reason: "limit" };
  if (row.fallback_at) return { active: true, reason: "manual" };
  return { active: false, reason: null };
}

/** The administrator's switch for the rest of this month. A new month starts without it. */
export async function setManualFallback(env: Env, on: boolean, actorUserId: string, now = new Date()): Promise<void> {
  const { cycle } = usageCycle(env, now);
  await env.DB.prepare(
    `INSERT INTO device_check_months (cycle, fallback_by, fallback_at) VALUES (?, ?, ?)
     ON CONFLICT(cycle) DO UPDATE SET fallback_by = excluded.fallback_by, fallback_at = excluded.fallback_at`,
  ).bind(cycle, on ? actorUserId : null, on ? now.toISOString() : null).run();
}

export interface UsageSummary {
  configured: boolean;
  cycleStart: string;
  nextStart: string;
  billingDay: number;
  used: number;
  limit: number;
  percent: number;
  refusedQuota: number;
  refusedRate: number;
  lastRefusalAt: string | null;
  fallback: FallbackState & { manualBy: string | null; manualAt: string | null };
}

export async function usageSummary(env: Env, now = new Date()): Promise<UsageSummary> {
  const { cycle, startsAt, endsAt } = usageCycle(env, now);
  const configured = fingerprintMode(env) !== "disabled";
  const row = configured ? await monthRow(env, cycle).catch(() => null) : null;
  const limit = monthlyLimit(env);
  const used = row?.identifications ?? 0;
  const fallback = configured ? await fallbackState(env, now) : { active: false, reason: null };
  return {
    configured,
    cycleStart: startsAt.toISOString(),
    nextStart: endsAt.toISOString(),
    billingDay: billingDay(env),
    used,
    limit,
    percent: Math.min(100, share(used, limit)),
    refusedQuota: row?.refused_quota ?? 0,
    refusedRate: row?.refused_rate ?? 0,
    lastRefusalAt: row?.refused_at ?? null,
    fallback: { ...fallback, manualBy: row?.fallback_by ?? null, manualAt: row?.fallback_at ?? null },
  };
}

/** Old dedupe rows; the months themselves stay as a small history. */
export function usageCleanup(env: Env, now: Date): D1PreparedStatement {
  return env.DB.prepare("DELETE FROM device_check_seen_events WHERE seen_at < ?").bind(new Date(now.getTime() - SEEN_FOR_MS).toISOString());
}
