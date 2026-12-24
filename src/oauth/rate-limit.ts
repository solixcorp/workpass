/**
 * Fixed-window request budgets for the grant routers that sit in front of
 * better-auth (device authorization, CIBA), whose own limiter never sees them.
 * Counters live in the shared `fingerprint_lookup_limits` table: shared across
 * isolates, pruned by the retention job, `window_start` counted in minutes.
 * The retention job drops rows whose window started more than ten minutes
 * ago, so a window must not be longer than that or it would reset early.
 */

import type { Env } from "../env";
import { requestClientIp } from "../security/rate-budget";

export interface Budget {
  allowed: boolean;
  /** Requests counted in this window, this one included. */
  count: number;
  retryAfterSeconds: number;
}

async function digest(value: string): Promise<string> {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Count one request against `key` and say whether it fits `limit` per window.
 * Keys are hashed, so client addresses are not kept in the clear. Throws on a
 * storage failure: callers refuse the request rather than run unmetered.
 */
export async function consumeBudget(env: Env, key: string, limit: number, windowSeconds: number): Promise<Budget> {
  const windowMinutes = Math.min(10, Math.max(1, Math.ceil(windowSeconds / 60)));
  const now = Date.now();
  const windowStart = Math.floor(now / (windowMinutes * 60_000)) * windowMinutes;
  const row = await env.DB.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE WHEN fingerprint_lookup_limits.window_start = excluded.window_start
         THEN fingerprint_lookup_limits.request_count + 1 ELSE 1 END,
       window_start = excluded.window_start
     RETURNING request_count`,
  ).bind(`grant-budget:${await digest(key)}`, windowStart).first<{ request_count: number }>();
  if (!row || !Number.isSafeInteger(row.request_count)) throw new Error("Request budget unavailable");
  return {
    allowed: row.request_count <= limit,
    count: row.request_count,
    retryAfterSeconds: Math.max(1, Math.ceil(((windowStart + windowMinutes) * 60_000 - now) / 1000)),
  };
}

/** The first refusal in a window is worth an audit row; the rest are noise. */
export function firstRefusal(budget: Budget, limit: number): boolean {
  return budget.count === limit + 1;
}

export function clientAddress(request: Request): string {
  return requestClientIp(request);
}
