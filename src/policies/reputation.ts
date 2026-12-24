/**
 * The reputation policy family (docs/design/authentik-policies.md): login
 * outcomes move a client-IP / account score toward or away from the
 * configured threshold and the policy fails when a relevant score is at or
 * below it. Scores decay by expiry rather than by half-life, matching the
 * authentik settings-driven expiry behavior.
 */

import type { Env } from "../env";

export const REPUTATION_SCORE_LIMIT = 100;

export interface ReputationConfig {
  /** `ip`, `username` (the account as seen from this client IP) or `both`. */
  check: "ip" | "username" | "both";
  threshold: number;
}

export function validateReputationConfig(config: unknown): ReputationConfig {
  const value = (config ?? {}) as Record<string, unknown>;
  const check = value.check === "username" || value.check === "both" ? value.check : value.check === "ip" ? "ip" : null;
  if (check === null) throw new Error("reputation config requires check = ip | username | both");
  const rawThreshold = value.threshold;
  const threshold = rawThreshold === undefined ? -3
    : typeof rawThreshold === "number" && Number.isInteger(rawThreshold) && rawThreshold >= -100 && rawThreshold <= 100
      ? rawThreshold : (() => { throw new Error("threshold must be an integer between -100 and 100"); })();
  return { check, threshold };
}

/** How long failed sign-ins count against an address, unless REPUTATION_EXPIRY_HOURS says otherwise. */
const DEFAULT_EXPIRY_HOURS = 36;

export function reputationExpiryHours(env: Env): number {
  const raw = env.REPUTATION_EXPIRY_HOURS;
  if (raw === undefined) return DEFAULT_EXPIRY_HOURS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 && parsed <= 8_760 ? parsed : DEFAULT_EXPIRY_HOURS;
}

function clampScore(score: number): number {
  return Math.max(-REPUTATION_SCORE_LIMIT, Math.min(REPUTATION_SCORE_LIMIT, score));
}

/**
 * The account half of the ledger is keyed on (user id, client IP), never on
 * the raw identifier a caller typed: anyone can submit a victim's address, so
 * a single global per-account score would let one attacker deny that account
 * everywhere. Keying on the pair limits a source to poisoning its own view of
 * the account; distributed guessing is still caught by the IP half and by the
 * per-account OPAQUE failure throttle (src/auth/opaque-routes.ts).
 */
export function accountReputationKey(userId: string, ip: string | null): string {
  return `${userId}|${ip ?? ""}`;
}

/**
 * A login outcome moves the IP and the (account, IP) scores (fail −1 /
 * success +1). Callers pass the resolved user id, so `Alice@corp`, `alice`
 * and `alice@corp` land on the same entry.
 *
 * Expiry anchors at the first failure of a negative run: further failures on
 * an entry that is already negative do not refresh `updated_at`, so a source
 * cannot keep a penalty alive forever by trickling failures. An expired entry
 * restarts from the new outcome instead of resuming its old score.
 */
export async function recordReputationOutcome(
  env: Env,
  ip: string | null,
  userId: string | null,
  success: boolean,
): Promise<void> {
  const delta = success ? 1 : -1;
  const now = new Date().toISOString();
  const cutoff = new Date(Date.now() - reputationExpiryHours(env) * 3_600_000).toISOString();
  const upsert = (kind: "ip" | "username", identifier: string) =>
    env.DB.prepare(
      `INSERT INTO reputation_scores (kind, identifier, score, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (kind, identifier) DO UPDATE SET
         score = CASE WHEN updated_at < ? THEN excluded.score
                      ELSE MAX(-${REPUTATION_SCORE_LIMIT}, MIN(${REPUTATION_SCORE_LIMIT}, score + excluded.score)) END,
         updated_at = CASE WHEN updated_at < ? OR excluded.score > 0 OR score >= 0 THEN excluded.updated_at
                           ELSE updated_at END`,
    ).bind(kind, identifier, delta, now, cutoff, cutoff);
  const statements = [];
  const usableIp = ip && ip.length > 0 && ip.length <= 64 ? ip : null;
  if (usableIp) statements.push(upsert("ip", usableIp));
  if (userId && userId.length > 0 && userId.length <= 128) {
    statements.push(upsert("username", accountReputationKey(userId, usableIp)));
  }
  if (statements.length > 0) await env.DB.batch(statements);
}

/** The current score, or null when the entry is missing or expired. */
export async function reputationScore(env: Env, kind: "ip" | "username", identifier: string | null): Promise<number | null> {
  if (!identifier) return null;
  const cutoff = new Date(Date.now() - reputationExpiryHours(env) * 3_600_000).toISOString();
  const row = await env.DB.prepare(
    "SELECT score, updated_at AS updatedAt FROM reputation_scores WHERE kind = ? AND identifier = ? LIMIT 1",
  ).bind(kind, identifier).first<{ score: number; updatedAt: string }>();
  if (!row || row.updatedAt < cutoff) return null;
  return row.score;
}

/**
 * Policy evaluation: the policy fails when a relevant score is at or below
 * the threshold (accumulated failures reaching the limit deny the login).
 */
export async function evaluateReputation(
  env: Env,
  config: ReputationConfig,
  context: { clientIp: string | null; userId: string | null },
): Promise<{ passing: boolean; messages: string[] }> {
  const relevant: Array<{ kind: "ip" | "username"; identifier: string | null }> = [];
  if (config.check === "ip" || config.check === "both") relevant.push({ kind: "ip", identifier: context.clientIp });
  if (config.check === "username" || config.check === "both") {
    relevant.push({
      kind: "username",
      identifier: context.userId ? accountReputationKey(context.userId, context.clientIp) : null,
    });
  }
  for (const check of relevant) {
    const score = await reputationScore(env, check.kind, check.identifier);
    if (score !== null && score <= config.threshold) {
      return { passing: false, messages: [`${check.kind} reputation ${score} is at or below ${config.threshold}`] };
    }
  }
  return { passing: true, messages: [] };
}
