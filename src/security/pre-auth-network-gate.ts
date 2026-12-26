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
/** What takes the place of the second factor, and the place or the device it rests on. */
export interface HeldExemption { reason: ExemptionReason; sourceId: string | null }
type Exemption = ({ exempt: true } & HeldExemption) | { exempt: false; reason: null; sourceId: null };
const benignReasons = new Set(["incognito_detected", "developer_tools_detected", "untrusted_device"]);

/** Does the device check say more than "not seen here before"? */
const beyondBenign = (reasons: readonly string[]): boolean => reasons.some((reason) => !benignReasons.has(reason));

/**
 * What speaks against trusting the device from now on. Everything beyond the
 * harmless reasons does, except that the provider could not place the address:
 * that is missing information, not a finding.
 */
export const deviceRiskReasons = (reasons: readonly string[]): string[] =>
  reasons.filter((reason) => !benignReasons.has(reason) && reason !== "geo_position_unavailable");
export const showsDeviceRisk = (reasons: readonly string[]): boolean => deviceRiskReasons(reasons).length > 0;

export async function evaluateAdaptiveMfaExemption(env: Env, input: AdaptiveMfaContext & { userId: string }): Promise<Exemption> {
  const none = { exempt: false, reason: null, sourceId: null } as const;
  if (await loadUserHasPrivilegedMfaRole(env, input.userId).catch(() => true)) return none;
  if (["step_up", "deny", "authenticator"].includes(input.riskAction ?? "") || beyondBenign(input.riskReasons ?? [])) return none;
  if ((input.request as unknown as { cf?: { country?: unknown } }).cf?.country === "T1") return none;
  // Where a device event was read it has to say the same.
  if (env.MFA_EXEMPT_CORPORATE_NETWORK !== "off" && (input.networkTier == null || input.networkTier === "tier0_corporate")) {
    const { matched, placeId } = await matchCorporateNetwork(env, { request: input.request });
    if (matched) return { exempt: true, reason: "corporate_network", sourceId: placeId };
  }
  if (env.MFA_EXEMPT_TRUSTED_DEVICE !== "off" && input.trustedDeviceId &&
    (input.networkTier == null || input.networkTier === "tier1_clean")) {
    if (await deviceStillTrusted(env, input.userId, input.trustedDeviceId).catch(() => false)) {
      return { exempt: true, reason: "trusted_device", sourceId: input.trustedDeviceId };
    }
  }
  return none;
}

async function deviceStillTrusted(env: Env, userId: string, deviceId: string): Promise<boolean> {
  return await env.DB.prepare(`SELECT id FROM trusted_devices WHERE id = ? AND user_id = ?
    AND mfa_verified = 1 AND revoked_at IS NULL AND expires_at > ? LIMIT 1`).bind(deviceId, userId, new Date().toISOString()).first() !== null;
}

export async function recordAdaptiveMfaExemption(env: Env, sessionToken: string, userId: string, held: HeldExemption,
  ttlMs = (held.reason === "trusted_device" ? 90 : 30) * 24 * 3600 * 1000): Promise<boolean> {
  if (!sessionToken || sessionToken.length > 512 || !userId) return false;
  try {
    const now = new Date();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS session_adaptive_mfa_exemptions (
      session_token TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (reason IN ('corporate_network', 'trusted_device')),
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, source_id TEXT)`).run();
    await env.DB.prepare(`INSERT INTO session_adaptive_mfa_exemptions (session_token, user_id, reason, created_at, expires_at, source_id)
      VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(session_token) DO UPDATE SET user_id = excluded.user_id,
      reason = excluded.reason, created_at = excluded.created_at, expires_at = excluded.expires_at, source_id = excluded.source_id`)
      .bind(sessionToken, userId, held.reason, now.toISOString(), new Date(now.getTime() + ttlMs).toISOString(), held.sourceId).run();
    return true;
  } catch { return false; }
}

/** Is what the exemption rests on still so? Throws when that cannot be read. */
async function exemptionHolds(env: Env, userId: string, held: HeldExemption, request: Request | null): Promise<boolean> {
  if (held.reason === "trusted_device") {
    return env.MFA_EXEMPT_TRUSTED_DEVICE !== "off" && held.sourceId !== null && await deviceStillTrusted(env, userId, held.sourceId);
  }
  if (env.MFA_EXEMPT_CORPORATE_NETWORK === "off") return false;
  if (request) {
    return (request as unknown as { cf?: { country?: unknown } }).cf?.country !== "T1" &&
      (await matchCorporateNetwork(env, { request, strict: true })).matched;
  }
  return held.sourceId !== null &&
    await env.DB.prepare("SELECT 1 AS ok FROM location_places WHERE id = ? AND enabled = 1").bind(held.sourceId).first() !== null;
}

/**
 * Does something still take the place of this session's second factor? Looked
 * at again on every use: once the device is no longer trusted, the place is
 * gone or the request comes from elsewhere, the exemption is over for good and
 * the session owes the factor. It stays signed in and is asked for it.
 * `request` is null only where no browser of the person is behind the use.
 */
export async function hasAdaptiveMfaExemption(env: Env, sessionToken: string | null | undefined, userId: string, request: Request | null): Promise<boolean> {
  if (!sessionToken || sessionToken.length > 512 || !userId) return false;
  try {
    if (await loadUserHasPrivilegedMfaRole(env, userId)) return false;
    const row = await env.DB.prepare(`SELECT e.reason, e.source_id AS sourceId FROM session_adaptive_mfa_exemptions e
      JOIN "session" s ON s.token = e.session_token AND s."userId" = e.user_id
      WHERE e.session_token = ? AND e.user_id = ? AND e.expires_at > ? LIMIT 1`)
      .bind(sessionToken, userId, new Date().toISOString()).first<HeldExemption>();
    if (!row) return false;
    if (await exemptionHolds(env, userId, row, request)) return true;
    // The challenge first: were the row gone without it, the session could go on changing the account.
    const { loginRequiresSecondFactor, owedFactorReason } = await import("../mfa/policy");
    if (await loginRequiresSecondFactor(env, userId)) {
      const { getStepUpChallenge, openStepUpChallenge } = await import("./step-up");
      if (["none", "satisfied"].includes((await getStepUpChallenge(env, sessionToken, true)).state)) {
        await openStepUpChallenge({ env, sessionToken, userId, reasons: [await owedFactorReason(env, userId)], requestPath: request ? new URL(request.url).pathname : "" });
      }
    }
    await env.DB.prepare("DELETE FROM session_adaptive_mfa_exemptions WHERE session_token = ? AND user_id = ?").bind(sessionToken, userId).run();
    return false;
  } catch { return false; }
}
