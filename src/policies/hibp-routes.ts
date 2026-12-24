/**
 * Breached-password range proxy for OPAQUE password entry.
 *
 *   GET /api/password/breach-range/:prefix
 *
 * Under OPAQUE the Worker never sees a password, so the "check HIBP" policy
 * toggle can only run in the browser. The browser hashes the candidate with
 * SHA-1 and asks for the k-anonymity range of its first five hex digits; the
 * suffix comparison stays in the browser. The Worker proxies the range (so the
 * page's CSP and the user's network never talk to a third party directly) and
 * only for callers that are about to set a password: a signed-in session (the
 * password change) or a live activation link (first password or reset). A
 * per-address budget keeps the proxy from becoming an open relay.
 */

import { Hono } from "hono";
import type { Env } from "../env";
import { edgeClientIp } from "../security/cidr";
import { createAuth } from "../auth/config";
import { findOpenActivation } from "../security/account-activation";
import { digestVisitorId } from "../security/fingerprint";

export const hibpRoutes = new Hono<{ Bindings: Env }>();

const PREFIX_PATTERN = /^[0-9A-Fa-f]{5}$/;
const REQUESTS_PER_MINUTE = 20;
export const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";

async function withinBudget(env: Env, request: Request): Promise<boolean> {
  const address = edgeClientIp(request.headers) ?? "local";
  const budgetKey = await digestVisitorId(env, `hibp-range:${address}`);
  const result = await env.DB.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE
         WHEN fingerprint_lookup_limits.window_start = excluded.window_start
         THEN fingerprint_lookup_limits.request_count + 1
         ELSE 1
       END,
       window_start = excluded.window_start
     RETURNING request_count`,
  ).bind(budgetKey, Math.floor(Date.now() / 60_000)).first<{ request_count: number }>();
  return (result?.request_count ?? Number.POSITIVE_INFINITY) <= REQUESTS_PER_MINUTE;
}

async function authorized(env: Env, request: Request): Promise<boolean> {
  const activationToken = request.headers.get("x-activation-token");
  if (activationToken) return (await findOpenActivation(env, activationToken)) !== null;
  const session = await createAuth(env).api.getSession({ headers: request.headers }).catch(() => null);
  return Boolean(session);
}

hibpRoutes.get("/api/password/breach-range/:prefix", async (context) => {
  context.header("Cache-Control", "no-store");
  const prefix = context.req.param("prefix");
  if (!PREFIX_PATTERN.test(prefix)) return context.json({ error: "prefix must be 5 hexadecimal characters" }, 400);
  if (!(await withinBudget(context.env, context.req.raw))) return context.json({ error: "Too many requests" }, 429);
  if (!(await authorized(context.env, context.req.raw))) return context.json({ error: "Unauthorized" }, 401);

  let upstream: Response;
  try {
    upstream = await fetch(`${HIBP_RANGE_URL}${prefix.toUpperCase()}`, {
      // Padding hides the real size of the range from anyone watching the wire.
      headers: { "Add-Padding": "true", "User-Agent": "workpass-password-policy" },
      signal: AbortSignal.timeout(5_000),
    });
  } catch {
    return context.json({ error: "Breach lookup is unavailable" }, 502);
  }
  if (!upstream.ok) return context.json({ error: "Breach lookup is unavailable" }, 502);
  const body = await upstream.text();
  // Range data is public and the same for every caller; a short private cache
  // lets a retried submit skip the round trip.
  return new Response(body, {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "private, max-age=300" },
  });
});
