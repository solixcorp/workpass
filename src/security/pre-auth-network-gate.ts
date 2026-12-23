import type { Env } from "../env";
import { validateGeoIpConfig } from "../policies/geoip";
import { policyClientIp } from "../policies/password-entry";
import { reputationScore, validateReputationConfig } from "../policies/reputation";
import { matchCorporateNetwork } from "./cidr";
import { parseAdminRoles, ROLE_DEFINITIONS } from "./delegated-rbac";

/** The owner's rule for an address whose sign-ins keep failing, unless an administrator chose another. */
const DEFAULT_IP_REPUTATION_THRESHOLD = -3;

type NetworkGateReason = "ok" | "tor_network" | "blocked_country" | "ip_reputation";

async function loginNetworkBindings(env: Env) {
  try {
    const rows = await env.DB.prepare(`SELECT p.type, p.config, b.negate
      FROM policy_bindings b JOIN policies p ON p.id = b.policy_id
      WHERE b.target = 'login' AND b.target_ref = '' AND b.enabled = 1 AND p.enabled = 1
      AND (p.type = 'geoip' OR (p.type = 'reputation' AND b.negate = 0))`)
      .all<{ type: string; config: string; negate: number }>();
    return rows.results;
  } catch { return []; }
}

/** Only account-independent signals can reject a request before identification. */
export async function evaluatePreAuthNetworkGate(env: Env, request: Request, options?: {
  enforceDefaultIpReputation?: boolean;
}): Promise<{ allowed: boolean; reason: NetworkGateReason }> {
  const cf = (request as unknown as { cf?: Record<string, unknown> }).cf;
  if (cf?.country === "T1") return { allowed: false, reason: "tor_network" };
  const country = typeof cf?.country === "string" ? cf.country.toUpperCase() : null;
  if (country && env.PRE_AUTH_BLOCKED_COUNTRIES?.split(",").some(code => code.trim().toUpperCase() === country)) {
    return { allowed: false, reason: "blocked_country" };
  }

  const ip = policyClientIp(request);
  let threshold: number | undefined;
  if (country || cf?.asn != null || ip) {
    for (const row of await loginNetworkBindings(env)) {
      try {
        const config: unknown = JSON.parse(row.config);
        if (row.type === "geoip" && (country || cf?.asn != null)) {
          const { countries, asns } = validateGeoIpConfig(config);
          if (!countries.length && !asns.length) continue;
          const matched = (country !== null && countries.includes(country)) ||
            (typeof cf?.asn === "number" && asns.includes(cf.asn));
          if (matched === (row.negate === 1)) return { allowed: false, reason: "blocked_country" };
        } else if (ip && row.type === "reputation") {
          const policy = validateReputationConfig(config);
          if (policy.check !== "username") threshold = Math.max(threshold ?? -Infinity, policy.threshold);
        }
      } catch {
        // The account-aware policy engine handles configuration errors at login.
      }
    }
  }
  if (ip) {
    const configured = env.PRE_AUTH_IP_REPUTATION_THRESHOLD?.trim();
    if (configured && /^[+-]?\d+$/.test(configured) && Number.isSafeInteger(Number(configured))) {
      threshold ??= Number(configured);
    }
    const chosen = threshold !== undefined;
    if (options?.enforceDefaultIpReputation) threshold ??= DEFAULT_IP_REPUTATION_THRESHOLD;
    if (threshold !== undefined) {
      const score = await reputationScore(env, "ip", ip).catch(() => null);
      // A registered company network has many people behind one address: the default record does not
      // close it. A threshold an administrator chose holds there as well.
      if (score !== null && score <= threshold && (chosen || !(await matchCorporateNetwork(env, { request })).matched)) {
        return { allowed: false, reason: "ip_reputation" };
      }
    }
  }
  return { allowed: true, reason: "ok" };
}

export function hasPrivilegedMfaRole(role: unknown): boolean {
  return parseAdminRoles(role).some(parsed => ROLE_DEFINITIONS.some(def => def.role === parsed));
}

export async function loadUserHasPrivilegedMfaRole(env: Env, userId: string): Promise<boolean> {
  const row = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1')
    .bind(userId).first<{ role: string | null }>();
  return !row || hasPrivilegedMfaRole(row.role);
}

export interface AdaptiveMfaContext {
  request: Request;
  trustedDeviceId?: string | null;
  riskAction?: "allow" | "step_up" | "deny" | "observe" | "authenticator";
  riskReasons?: readonly string[];
  networkTier?: string | null;
}

type ExemptionReason = "corporate_network" | "trusted_device";
type Exemption = { exempt: true; reason: ExemptionReason } | { exempt: false; reason: null };
const benignReasons = new Set(["incognito_detected", "developer_tools_detected", "untrusted_device"]);

/** Does the device check say more than "not seen here before"? */
const beyondBenign = (reasons: readonly string[]): boolean => reasons.some((reason) => !benignReasons.has(reason));

/**
 * Does it speak against trusting the device from now on? Everything beyond the
 * harmless reasons does, except that the provider could not place the address:
 * that is missing information, not a finding.
 */
export const showsDeviceRisk = (reasons: readonly string[]): boolean => beyondBenign(reasons.filter((reason) => reason !== "geo_position_unavailable"));

export async function evaluateAdaptiveMfaExemption(env: Env, input: AdaptiveMfaContext & { userId: string }): Promise<Exemption> {
  const none = { exempt: false, reason: null } as const;
  if (await loadUserHasPrivilegedMfaRole(env, input.userId).catch(() => true)) return none;
  if (["step_up", "deny", "authenticator"].includes(input.riskAction ?? "") || beyondBenign(input.riskReasons ?? [])) return none;
  if ((input.request as unknown as { cf?: { country?: unknown } }).cf?.country === "T1") return none;
  if (env.MFA_EXEMPT_CORPORATE_NETWORK !== "off" &&
    // Where a device event was read it has to say the same.
    (input.networkTier == null || input.networkTier === "tier0_corporate") && (await matchCorporateNetwork(env, { request: input.request })).matched) {
    return { exempt: true, reason: "corporate_network" };
  }
  if (env.MFA_EXEMPT_TRUSTED_DEVICE !== "off" && input.trustedDeviceId &&
    (input.networkTier == null || input.networkTier === "tier1_clean")) {
    const active = await env.DB.prepare(`SELECT id FROM trusted_devices WHERE id = ? AND user_id = ?
      AND revoked_at IS NULL AND expires_at > ? LIMIT 1`)
      .bind(input.trustedDeviceId, input.userId, new Date().toISOString()).first().catch(() => null);
    if (active) return { exempt: true, reason: "trusted_device" };
  }
  return none;
}

export async function recordAdaptiveMfaExemption(env: Env, sessionToken: string, userId: string, reason: ExemptionReason,
  ttlMs = 30 * 24 * 3600 * 1000): Promise<boolean> {
  if (!sessionToken || sessionToken.length > 512 || !userId) return false;
  try {
    const now = new Date();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS session_adaptive_mfa_exemptions (
      session_token TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (reason IN ('corporate_network', 'trusted_device')),
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL)`).run();
    await env.DB.prepare(`INSERT INTO session_adaptive_mfa_exemptions (session_token, user_id, reason, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT(session_token) DO UPDATE SET user_id = excluded.user_id,
      reason = excluded.reason, created_at = excluded.created_at, expires_at = excluded.expires_at`)
      .bind(sessionToken, userId, reason, now.toISOString(), new Date(now.getTime() + ttlMs).toISOString()).run();
    return true;
  } catch { return false; }
}

export async function hasAdaptiveMfaExemption(env: Env, sessionToken: string | null | undefined, userId: string): Promise<boolean> {
  if (!sessionToken || sessionToken.length > 512 || !userId) return false;
  try {
    if (await loadUserHasPrivilegedMfaRole(env, userId)) return false;
    const row = await env.DB.prepare(`SELECT 1 AS ok FROM session_adaptive_mfa_exemptions e
      JOIN "session" s ON s.token = e.session_token AND s."userId" = e.user_id
      WHERE e.session_token = ? AND e.user_id = ? AND e.expires_at > ? LIMIT 1`)
      .bind(sessionToken, userId, new Date().toISOString()).first();
    return row !== null;
  } catch { return false; }
}
