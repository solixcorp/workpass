import type { Env } from "../env";
import { edgeClientIp } from "./cidr";

/**
 * Fixed-window counters shared across isolates, kept in the same
 * fingerprint_lookup_limits table the per-minute budgets use.
 *
 * The stored window_start is the minute at which the window ENDS. The
 * retention job deletes rows whose window_start lies more than ten minutes in
 * the past; storing the end means it only ever removes windows that have
 * already closed, so an hour-long budget is never reset early by the cron.
 *
 * Every function returns null (or throws nothing) on a storage failure, and
 * callers fail closed on null.
 */

export interface BudgetResult {
  allowed: boolean;
  /** Requests counted in this window, including this one. */
  count: number;
  retryAfter: number;
}

function windowEnd(windowMs: number, now: number): { endMinute: number; endsAt: number } {
  const index = Math.floor(now / windowMs);
  const endsAt = (index + 1) * windowMs;
  return { endMinute: Math.ceil(endsAt / 60_000), endsAt };
}

/** Count one request against `key` and say whether it is within `limit`. */
export async function consumeBudget(env: Env, key: string, limit: number, windowMs: number): Promise<BudgetResult | null> {
  const now = Date.now();
  const { endMinute, endsAt } = windowEnd(windowMs, now);
  try {
    const row = await env.DB.prepare(
      `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
       VALUES (?, ?, 1)
       ON CONFLICT(budget_key) DO UPDATE SET
         request_count = CASE WHEN fingerprint_lookup_limits.window_start = excluded.window_start
           THEN fingerprint_lookup_limits.request_count + 1 ELSE 1 END,
         window_start = excluded.window_start
       RETURNING request_count`,
    ).bind(key.slice(0, 256), endMinute).first<{ request_count: number }>();
    if (!row || !Number.isSafeInteger(row.request_count)) return null;
    return {
      allowed: row.request_count <= limit,
      count: row.request_count,
      retryAfter: Math.max(1, Math.ceil((endsAt - now) / 1000)),
    };
  } catch {
    return null;
  }
}

export type BudgetLimit = readonly [key: string, limit: number, windowMs: number];

/**
 * Count one request against every budget, or against none when any of them is
 * used up, so that one refusing limit never spends the others. `count` and
 * `retryAfter` describe the refusing budget.
 */
export async function consumeBudgets(env: Env, limits: readonly BudgetLimit[]): Promise<BudgetResult | null> {
  const now = Date.now();
  const windows = limits.map(([key, limit, windowMs]) => ({ key: key.slice(0, 256), limit, ...windowEnd(windowMs, now) }));
  const retryAfter = (endsAt: number) => Math.max(1, Math.ceil((endsAt - now) / 1000));
  const counts = (results: D1Result[]) => results.map((result) => (result.results[0] as { request_count?: unknown } | undefined)?.request_count);
  const db = env.DB;
  try {
    const current = counts(await db.batch(windows.map(({ key, endMinute }) =>
      db.prepare("SELECT request_count FROM fingerprint_lookup_limits WHERE budget_key = ? AND window_start = ?").bind(key, endMinute))));
    const full = windows.findIndex(({ limit }, index) => Number(current[index] ?? 0) >= limit);
    if (full !== -1) return { allowed: false, count: Number(current[full]), retryAfter: retryAfter(windows[full]!.endsAt) };
    const spent = counts(await db.batch(windows.map(({ key, endMinute }) => db.prepare(
      `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
       VALUES (?, ?, 1)
       ON CONFLICT(budget_key) DO UPDATE SET
         request_count = CASE WHEN fingerprint_lookup_limits.window_start = excluded.window_start
           THEN fingerprint_lookup_limits.request_count + 1 ELSE 1 END,
         window_start = excluded.window_start
       RETURNING request_count`,
    ).bind(key, endMinute))));
    if (!spent.every((count) => Number.isSafeInteger(count))) return null;
    const over = windows.findIndex(({ limit }, index) => (spent[index] as number) > limit);
    if (over === -1) return { allowed: true, count: (spent[0] as number | undefined) ?? 0, retryAfter: retryAfter(windows[0]?.endsAt ?? now) };
    // A parallel request took the last slot after the check: return this one's counts.
    await db.batch(windows.map(({ key, endMinute }) => db.prepare(
      "UPDATE fingerprint_lookup_limits SET request_count = request_count - 1 WHERE budget_key = ? AND window_start = ? AND request_count > 0",
    ).bind(key, endMinute)));
    return { allowed: false, count: spent[over] as number, retryAfter: retryAfter(windows[over]!.endsAt) };
  } catch {
    return null;
  }
}

/** Give back one request that consumeBudget counted in the current window, once it turned out not to count. */
export async function releaseBudget(env: Env, key: string, windowMs: number): Promise<void> {
  const { endMinute } = windowEnd(windowMs, Date.now());
  await env.DB.prepare(
    "UPDATE fingerprint_lookup_limits SET request_count = request_count - 1 WHERE budget_key = ? AND window_start = ? AND request_count > 0",
  ).bind(key.slice(0, 256), endMinute).run().catch(() => undefined);
}

/**
 * Whether one of the budgets is used up now, without counting anything: a screen that offers an action says so
 * before it is tried. Null when it cannot be read.
 */
export async function budgetsSpent(env: Env, limits: readonly BudgetLimit[]): Promise<{ spent: boolean; retryAfter: number } | null> {
  const now = Date.now();
  const windows = limits.map(([key, limit, windowMs]) => ({ key: key.slice(0, 256), limit, ...windowEnd(windowMs, now) }));
  try {
    const results = await env.DB.batch(windows.map(({ key, endMinute }) =>
      env.DB.prepare("SELECT request_count FROM fingerprint_lookup_limits WHERE budget_key = ? AND window_start = ?").bind(key, endMinute)));
    const full = windows.findIndex(({ limit }, index) => Number((results[index]?.results[0] as { request_count?: unknown } | undefined)?.request_count ?? 0) >= limit);
    return full === -1 ? { spent: false, retryAfter: 0 } : { spent: true, retryAfter: Math.max(1, Math.ceil((windows[full]!.endsAt - now) / 1000)) };
  } catch {
    return null;
  }
}

/** Forget a budget, e.g. a failure count once the right code was entered. */
export async function resetBudget(env: Env, key: string): Promise<void> {
  await env.DB.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key = ?").bind(key.slice(0, 256)).run().catch(() => undefined);
}

/** The caller's address as Cloudflare reports it; tests and local runs share one bucket. */
export function requestClientIp(request: Request): string {
  return edgeClientIp(request.headers) ?? "unknown";
}
