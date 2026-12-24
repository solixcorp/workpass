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

/** Forget a budget, e.g. a failure count once the right code was entered. */
export async function resetBudget(env: Env, key: string): Promise<void> {
  await env.DB.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key = ?").bind(key.slice(0, 256)).run().catch(() => undefined);
}

/** The caller's address as Cloudflare reports it; tests and local runs share one bucket. */
export function requestClientIp(request: Request): string {
  return edgeClientIp(request.headers) ?? "unknown";
}
