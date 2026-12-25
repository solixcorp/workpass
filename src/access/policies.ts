/**
 * The application access-policy engine: per-application group gating,
 * authentication-method constraints, token lifetimes, prior-success bypass
 * windows and enforcement modes. Policy subjects are protocol-qualified:
 * "saml:<entityId>", "oidc:<clientId>", "wsfed:<realm>", "swa:<origin>".
 *
 * Evaluation contract:
 * - groups: an empty configured group set is open to every authenticated
 *   user; a non-empty set requires intersection with the user's memberships.
 * - enforcement "enforce" rejects on failure; "observe" records the outcome
 *   in the audit stream but lets the request through (transition mode).
 */

import type { Env } from "../env";
import { hasActiveTemporalGrant } from "./requests";
import { evaluateBoundPolicies, loadUserSnapshot } from "../policies/engine";
import type { PolicyEvaluationContext } from "../policies/types";
import { APP_MFA_METHODS, availableAppMfaMethods } from "../mfa/app-methods";
import { externalOrganizationAllows } from "../accounts/external-access";
import { hasActiveStagedGrant } from "../iga/multi-stage-and-chatops";
import { evaluateDevicePostureGate } from "../posture/routes";

export interface AppAccessPolicy {
  subject: string;
  /** csv from { password, passkey }; the login handoff offers only these. */
  allowedMethods: string;
  /** Token/assertion lifetime override in seconds; null keeps the protocol default. */
  sessionTtlSeconds: number | null;
  /** A prior successful issuance within this window skips consent friction. */
  bypassWindowSeconds: number;
  enforcementMode: "enforce" | "observe";
  /** Applications with this flag require the user to have a second factor. */
  requireMfa: boolean;
  mfaMaxAgeSeconds?: number | null;
  mfaMethods?: string[];
  groups: string[];
  /**
   * Per-account authorization dimension: when set, the user must hold
   * membership in this account (either member role) on top of the group
   * gate. null keeps the policy platform-wide.
   */
  requiredAccount: string | null;
}

export interface PolicyEvaluation {
  allowed: boolean;
  /** Set when enforcement mode is observe and a rule failed. */
  observedOnly: boolean;
  reason: string | null;
}

const SUBJECT_PATTERN = /^(saml|oidc|wsfed|swa|app):[A-Za-z0-9_.:\/-]{1,2000}$/;
const METHOD_PATTERN = /^[a-z]+$/;
const MAX_METHODS = 8;
const MAX_TTL_SECONDS = 43_200; // 12h
const MIN_TTL_SECONDS = 60;

export function validMfaMaxAge(value: unknown): value is number | null {
  return value === null || value === 0 ||
    (typeof value === "number" && Number.isInteger(value) && value >= 60 && value <= 86_400);
}

export function validateAppAccessPolicy(policy: AppAccessPolicy): void {
  if (policy.mfaMaxAgeSeconds !== undefined && !validMfaMaxAge(policy.mfaMaxAgeSeconds)) {
    throw new Error("MFA maximum age must be null, 0, or 60 to 86400 seconds");
  }
  if (!Array.isArray(policy.mfaMethods ?? []) || (policy.mfaMethods ?? []).some((m) => !(APP_MFA_METHODS as readonly string[]).includes(m))) {
    throw new Error("알 수 없는 2차 인증 방법입니다.");
  }
  if (!SUBJECT_PATTERN.test(policy.subject)) throw new Error("Invalid policy subject");
  const methods = policy.allowedMethods.split(",");
  if (methods.length > MAX_METHODS || methods.some((m) => !METHOD_PATTERN.test(m))) {
    throw new Error("Invalid allowed methods");
  }
  if (
    policy.sessionTtlSeconds !== null &&
    (!Number.isInteger(policy.sessionTtlSeconds) ||
      policy.sessionTtlSeconds < MIN_TTL_SECONDS ||
      policy.sessionTtlSeconds > MAX_TTL_SECONDS)
  ) {
    throw new Error("Session TTL must be between 60s and 12h");
  }
  if (!Number.isInteger(policy.bypassWindowSeconds) || policy.bypassWindowSeconds < 0 || policy.bypassWindowSeconds > 86_400) {
    throw new Error("Bypass window must be between 0 and 24h");
  }
  if (policy.requiredAccount !== null && !/^[0-9a-zA-Z_-]{1,64}$/.test(policy.requiredAccount)) {
    throw new Error("Invalid required account id");
  }
}

export async function upsertAppAccessPolicy(env: Env, policy: AppAccessPolicy, updatedBy: string): Promise<void> {
  validateAppAccessPolicy(policy);
  if (policy.requireMfa && policy.mfaMethods?.includes("push")) {
    // The phone that approves must be signed in to WorkPass itself: asked for there, nobody could sign in or enroll one.
    const { workpassClientId } = await import("../auth/workpass");
    if (policy.subject === `oidc:${await workpassClientId(env)}`) {
      throw new Error("WorkPass 로그인에는 휴대폰 승인을 고를 수 없어요. 승인할 휴대폰도 먼저 WorkPass에 로그인해야 해요.");
    }
  }
  if (policy.enforcementMode === "enforce" && policy.requireMfa) {
    const disabled = (await availableAppMfaMethods(env)).find((method) => policy.mfaMethods?.includes(method.id) && !method.enabledGlobally);
    if (disabled) throw new Error(`${disabled.label} 인증 방법을 사용할 수 없습니다.`);
  }
  if (policy.requiredAccount !== null) {
    const account = await env.DB.prepare("SELECT id FROM accounts WHERE id = ?")
      .bind(policy.requiredAccount).first();
    if (!account) throw new Error("Required account does not exist");
  }
  await env.DB.prepare(
    `INSERT INTO app_access_policies
       (subject, allowed_methods, session_ttl_seconds, bypass_window_seconds, enforcement_mode, require_mfa, mfa_methods, mfa_max_age_seconds, required_account, updated_by, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (subject) DO UPDATE SET
       allowed_methods = excluded.allowed_methods,
       session_ttl_seconds = excluded.session_ttl_seconds,
       bypass_window_seconds = excluded.bypass_window_seconds,
       enforcement_mode = excluded.enforcement_mode,
        require_mfa = excluded.require_mfa,
        mfa_methods = excluded.mfa_methods,
        mfa_max_age_seconds = CASE WHEN ? = 1 THEN excluded.mfa_max_age_seconds ELSE app_access_policies.mfa_max_age_seconds END,
       required_account = excluded.required_account,
       updated_by = excluded.updated_by,
       updated_at = excluded.updated_at`,
  )
    .bind(
      policy.subject,
      policy.allowedMethods,
      policy.sessionTtlSeconds,
      policy.bypassWindowSeconds,
      policy.enforcementMode,
      policy.requireMfa ? 1 : 0,
      [...new Set(policy.mfaMethods ?? [])].join(","),
      policy.mfaMaxAgeSeconds ?? null,
      policy.requiredAccount,
      updatedBy,
      new Date().toISOString(),
      policy.mfaMaxAgeSeconds === undefined ? 0 : 1,
    )
    .run();
  // The configured group set is the gate itself: rewrite it wholesale so an
  // update replaces the previous membership and a dropped group un-gates.
  await env.DB.prepare("DELETE FROM app_policy_groups WHERE subject = ?")
    .bind(policy.subject)
    .run();
  if (policy.groups.length > 0) {
    const statements = [];
    for (const groupId of policy.groups) {
      statements.push(
        env.DB.prepare("INSERT INTO app_policy_groups (subject, group_id) VALUES (?, ?)")
          .bind(policy.subject, groupId),
      );
    }
    await env.DB.batch(statements);
  }
}

export async function loadAppAccessPolicy(env: Env, subject: string): Promise<AppAccessPolicy | null> {
  const row = await env.DB.prepare(
    `SELECT app_access_policies.*, allowed_methods AS allowedMethods, session_ttl_seconds AS sessionTtlSeconds,
            bypass_window_seconds AS bypassWindowSeconds, enforcement_mode AS enforcementMode, require_mfa AS requireMfa,
            required_account AS requiredAccount, mfa_methods AS mfaMethods
     FROM app_access_policies WHERE subject = ?`,
  ).bind(subject).first<{
    subject: string;
    allowedMethods: string;
    sessionTtlSeconds: number | null;
    bypassWindowSeconds: number;
    enforcementMode: "enforce" | "observe";
    requireMfa: number;
    mfaMethods: string;
    mfa_max_age_seconds?: number | null;
    requiredAccount: string | null;
  }>();
  if (!row) return null;
  const groups = await env.DB.prepare(
    "SELECT group_id FROM app_policy_groups WHERE subject = ?",
  ).bind(subject).all<{ group_id: string }>();
  return {
    subject: row.subject,
    allowedMethods: row.allowedMethods,
    sessionTtlSeconds: row.sessionTtlSeconds,
    bypassWindowSeconds: row.bypassWindowSeconds,
    enforcementMode: row.enforcementMode as "enforce" | "observe",
    requireMfa: row.requireMfa === 1,
    mfaMethods: row.mfaMethods ? row.mfaMethods.split(",") : [],
    mfaMaxAgeSeconds: row.mfa_max_age_seconds ?? null,
    requiredAccount: row.requiredAccount,
    groups: groups.results.map((r) => r.group_id),
  };
}

/** The group gate: an empty configured group set is open; otherwise intersection required. */
export async function userFulfillsGroupGate(env: Env, policy: AppAccessPolicy, userId: string): Promise<boolean> {
  if (policy.groups.length === 0) return true;
  if (!userId) return false;
  const memberships = await env.DB.prepare(
    `SELECT COUNT(*) AS count FROM directory_group_members
     WHERE user_id = ? AND group_id IN (${policy.groups.map(() => "?").join(", ")})`,
  )
    .bind(userId, ...policy.groups)
    .first<{ count: number }>();
  return (memberships?.count ?? 0) > 0;
}

/** The account gate: membership in the required account (any member role). */
export async function userFulfillsAccountGate(env: Env, policy: AppAccessPolicy, userId: string): Promise<boolean> {
  // A null/missing field keeps the policy platform-wide, so policy objects
  // predating this column keep their behavior.
  if (!policy.requiredAccount) return true;
  if (!userId) return false;
  const membership = await env.DB.prepare(
    "SELECT 1 FROM account_members WHERE account_id = ? AND user_id = ? LIMIT 1",
  ).bind(policy.requiredAccount, userId).first();
  return membership !== null;
}

/** Evaluate a policy for a user; returns whether the access may proceed. */
export interface AccessPolicyRuntimeContext {
  clientIp?: string | null;
  /** Extra caller context surfaced to bound policies (prompt data etc.). */
  context?: Record<string, unknown>;
}

export async function evaluateAppAccess(
  env: Env,
  policy: AppAccessPolicy,
  userId: string,
  runtime: AccessPolicyRuntimeContext = {},
): Promise<PolicyEvaluation> {
  if (!(await externalOrganizationAllows(env, userId, policy.subject))) {
    return { allowed: false, observedOnly: false, reason: "the application is not allowed for this external organization member" };
  }
  // The account gate is a membership requirement, not a group grant, so a
  // temporal grant bypasses only the group side, never this gate.
  if (!(await userFulfillsAccountGate(env, policy, userId))) {
    if (policy.enforcementMode === "observe") {
      return { allowed: true, observedOnly: true, reason: "account gate would reject (observe mode)" };
    }
    return { allowed: false, observedOnly: false, reason: "the user is not a member of the required account" };
  }
  const allowed = await userFulfillsGroupGate(env, policy, userId);
  const temporal = !allowed && (await hasActiveTemporalGrant(env, policy.subject, userId) ||
    await hasActiveStagedGrant(env, userId, policy.subject).catch(() => false));
  if (allowed || temporal) {
    const user = userId ? await loadUserSnapshot(env, userId) : null;
    const posture = await evaluateDevicePostureGate(env, { userId, userEmail: user?.email ?? "", subject: policy.subject })
      .catch((error: unknown) => {
        if (error instanceof Error && /no such table: device_posture_policies\b/i.test(error.message)) {
          return { allowed: true, mode: "off", reasons: [] } as const;
        }
        throw error;
      });
    if (!posture.allowed) {
      if (policy.enforcementMode === "observe") {
        return { allowed: true, observedOnly: true, reason: "device posture would deny (observe mode)" };
      }
      return { allowed: false, observedOnly: false, reason: posture.reasons.join("; ") || "device posture denied access" };
    }
    // Bound policies (application target) run after the structural gates; a
    // grant or group membership cannot widen what a bound policy denies.
    const policyResult = await evaluateBoundPolicies(
      env,
      "application",
      policy.subject,
      {
        user,
        clientIp: runtime.clientIp ?? null,
        subject: policy.subject,
        context: runtime.context ?? {},
        // Bound-policy evaluation always happens at an SSO surface: the
        // protocol route is issuing an assertion/token for the application.
        ssoFlow: true,
      } satisfies PolicyEvaluationContext,
    );
    if (policyResult.passing) return { allowed: true, observedOnly: false, reason: null };
    if (policy.enforcementMode === "observe") {
      return { allowed: true, observedOnly: true, reason: "a bound policy would deny (observe mode)" };
    }
    return {
      allowed: false,
      observedOnly: false,
      reason: policyResult.messages.join("; ") || "a bound policy denied access",
    };
  }
  if (policy.enforcementMode === "observe") {
    return { allowed: true, observedOnly: true, reason: "group gate would reject (observe mode)" };
  }
  return { allowed: false, observedOnly: false, reason: "the user does not belong to a required group" };
}

export async function hasEnabledOidcApplication(env: Env, clientId: string): Promise<boolean> {
  const registered = await env.DB.prepare(
    "SELECT 1 AS ok FROM applications WHERE protocol = 'oidc' AND binding = ? AND enabled = 1 LIMIT 1",
  ).bind(clientId).first<{ ok: number }>();
  return registered !== null;
}

/**
 * Non-interactive issuance check for refresh, token exchange and backchannel requests.
 * When `requireRegistration` is set, the client must be bound to an enabled application.
 */
export async function userMayUseOidcClient(
  env: Env,
  userId: string,
  clientId: string,
  options: { requireRegistration?: boolean } = {},
): Promise<boolean> {
  if (!userId || !clientId) return false;
  if (options.requireRegistration && !(await hasEnabledOidcApplication(env, clientId))) return false;
  if (!(await externalOrganizationAllows(env, userId, `oidc:${clientId}`))) return false;
  const policy = await loadAppAccessPolicy(env, `oidc:${clientId}`);
  return !policy || (await evaluateAppAccess(env, policy, userId)).allowed;
}

/** Record a successful issuance for the prior-success bypass and the activity views. */
export async function recordAppIssuance(env: Env, subject: string, userId: string, method: string, enforcementMode: string): Promise<void> {
  const protocol = subject.startsWith("saml:") ? "saml" : subject.startsWith("wsfed:") ? "wsfed" : null;
  if (protocol) {
    const { recordFirstAppAccess } = await import("../security/first-app-access");
    await recordFirstAppAccess(env, { userId, protocol, binding: subject.slice(protocol.length + 1), path: protocol === "saml" ? "/saml/sso" : "/wsfed/signin" });
  }
  await env.DB.prepare(
    `INSERT INTO app_issuance_history (subject, user_id, issued_at, enforcement_mode, method)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT (subject, user_id, issued_at) DO NOTHING`,
  )
    .bind(subject, userId, new Date().toISOString(), enforcementMode, method)
    .run();
  const { recordAppGrant } = await import("../security/app-grants");
  await recordAppGrant(env, { userId, subject, kind: "sign_in", method });
}

/** A prior successful issuance within the bypass window. */
export async function hasRecentAppIssuance(env: Env, subject: string, userId: string, windowSeconds: number): Promise<boolean> {
  if (windowSeconds <= 0) return false;
  const cutoff = new Date(Date.now() - windowSeconds * 1000).toISOString();
  const row = await env.DB.prepare(
    `SELECT issued_at FROM app_issuance_history
     WHERE subject = ? AND user_id = ? AND issued_at >= ? LIMIT 1`,
  ).bind(subject, userId, cutoff).first<{ issued_at: string }>();
  return row !== null;
}

/** The policy's token lifetime, clamped to the protocol's safety bounds. */
export function policyTtlSeconds(policy: AppAccessPolicy | null, fallbackSeconds: number): number {
  const raw = policy?.sessionTtlSeconds ?? null;
  if (raw === null || !Number.isInteger(raw)) return fallbackSeconds;
  return Math.min(Math.max(raw, MIN_TTL_SECONDS), MAX_TTL_SECONDS);
}
