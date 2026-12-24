/**
 * The OPAQUE login gate, applied after the cryptography succeeds and BEFORE
 * the session issues. It restores parity with the password/username/passkey
 * login paths that Better Auth + the risk middleware already cover:
 *
 * 1. Account state: a banned account (or one whose row cannot be read) is
 *    denied — enrollment keys must never resurrect a disabled identity.
 * 2. `login` policy bindings (docs/design/authentik-policies.md): the same
 *    login surface plaintext sign-in runs (password expiry/unusable, geoip,
 *    reputation, expressions). A failing or erroring binding set denies with
 *    the gate's uniform error; the messages stay server-side.
 * 3. Device risk: whenever FINGERPRINT_SERVER_API_KEY is set (and
 *    FINGERPRINT_BREAK_GLASS is not), the fingerprint event the client
 *    submitted at /auth/start is verified, claimed (single use) and
 *    risk-evaluated here. The session is withheld on deny and on any
 *    missing or unverifiable event; a `step_up` decision issues the session
 *    with a step-up challenge when the account has an enrollable second
 *    factor (src/security/step-up.ts). Without one, a device that is merely
 *    new (isNewDeviceOnly) still signs in; any stronger reason is denied.
 *    Whoever has an authenticator app is not denied: the password and a code
 *    from the app, given together, get past every verdict about the device.
 *
 * Decisions are recorded through the shared risk-decision writer so the
 * OPAQUE surface audits exactly like the other login flows.
 */

import type { Env } from "../env";
import { loadUserHasPrivilegedMfaRole } from "../security/pre-auth-network-gate";
import { alertRiskyLogin, isBlockingRisk } from "../security/risky-login-alert";
import {
  claimAndConsumeFingerprintEvent,
  consumeFingerprintLookupBudget,
  evaluateFingerprintRisk,
  fingerprintBlocksSignIn,
  fingerprintMode,
  isNewDeviceOnly,
  type FingerprintRisk,
  recordFingerprintObservation,
  verifyFingerprintEvent,
} from "../security/fingerprint";
import { writeRiskDecision } from "../security/risk-auth-middleware";
import { riskSecondFactors, usableSecondFactors } from "../security/step-up";
import { hasAuthenticator } from "../mfa/authenticator-code";
import { evaluateLoginSurface, loginRuntimeFromRequest, type LoginMethod } from "../policies/password-entry";

export interface OpaqueLoginGateInput {
  /** The acting user, when the login identified one. */
  userId: string | null;
  /** The fingerprint event id submitted at /auth/start, if any. */
  eventId: string | null;
  /** The finish request, for lookup budgets and origin checks. */
  request: Request;
  contextPath: string;
  /** What proved the person; the password unless said otherwise. */
  method?: LoginMethod;
  /** An authenticator code was right as well. It answers for the device, not for the account or the policies. */
  authenticator?: boolean;
}

export type OpaqueLoginDecision = {
  allowed: boolean;
  /** `authenticator`: refused on the password alone, and the account has an app to answer with. */
  action: "allow" | "step_up" | "deny" | "authenticator";
  reasons: string[];
  visitorDigest?: string | null;
  trustedDeviceId?: string | null;
  networkTier?: string | null;
};

async function recordDecision(
  env: Env,
  userId: string | null,
  eventId: string | null,
  action: "allow" | "step_up" | "deny" | "observe",
  reasons: string[],
  contextPath: string,
): Promise<void> {
  try {
    await writeRiskDecision(env, userId, eventId, action, reasons, contextPath);
  } catch {
    // Decision recording is best-effort here; the caller treats gate
    // denials as final regardless.
  }
}

export async function evaluateOpaqueLoginGate(env: Env, input: OpaqueLoginGateInput): Promise<OpaqueLoginDecision> {
  const reasons: string[] = [];

  // 1. Account state — fail closed when the row cannot be read at all.
  if (input.userId) {
    const account = await env.DB.prepare(
      'SELECT banned FROM "user" WHERE id = ? LIMIT 1',
    ).bind(input.userId).first<{ banned: number | null }>().catch(() => null);
    if (!account) return { allowed: false, action: "deny", reasons: ["account_unavailable"] };
    if (account.banned === 1) return { allowed: false, action: "deny", reasons: ["account_disabled"] };

    // 2. Login policy bindings, before the fingerprint event is claimed so a
    // policy denial does not burn the device check.
    const surface = await evaluateLoginSurface(
      env,
      input.userId,
      loginRuntimeFromRequest(input.request, input.contextPath, input.method ?? "password"),
    ).catch(() => ({ passing: false, messages: [] as string[] }));
    if (!surface.passing) return { allowed: false, action: "deny", reasons: ["login_policy"] };
  }

  if (fingerprintMode(env) === "disabled") return { allowed: true, action: "allow", reasons };
  // Without blocking the device is still read and recorded, and sign-in goes on.
  const blocks = fingerprintBlocksSignIn(env);
  const pass = (list: string[]): OpaqueLoginDecision => ({ allowed: true, action: "allow", reasons: list });

  // A device that is refused on the password alone gets in with the authenticator app beside it.
  const refuse = async (list: string[], device: Partial<OpaqueLoginDecision> = {}): Promise<OpaqueLoginDecision> => {
    if (input.authenticator) return { ...pass(list), ...device };
    const app = input.userId !== null && (input.method ?? "password") === "password" && await hasAuthenticator(env, input.userId);
    return { allowed: false, action: app ? "authenticator" : "deny", reasons: list, ...device };
  };

  // 3. Device risk: the shared login pipeline.
  let withinBudget = false;
  try {
    withinBudget = await consumeFingerprintLookupBudget({ env, request: input.request, limit: 10 });
  } catch {
    withinBudget = false;
  }
  if (!withinBudget) reasons.push("lookup_rate_limited");

  const verified = withinBudget && input.eventId
    ? await verifyFingerprintEvent({ env, request: input.request, eventId: input.eventId })
    : { event: null, error: input.eventId ? undefined : "missing_event" as const };

  if (!verified.event) {
    reasons.push(verified.error ?? "invalid_event");
    await recordDecision(env, null, input.eventId, blocks ? "deny" : "observe", reasons, input.contextPath);
    return blocks ? await refuse(reasons) : pass(reasons);
  }

  const event = verified.event;
  let claimed = false;
  try {
    claimed = await claimAndConsumeFingerprintEvent({
      env,
      eventId: event.eventId,
      userId: input.userId,
      context: input.contextPath,
    });
  } catch {
    claimed = false;
  }
  if (!claimed) {
    reasons.push("replayed_event");
    await recordDecision(env, null, event.eventId, blocks ? "deny" : "observe", reasons, input.contextPath);
    return blocks ? await refuse(reasons) : pass(reasons);
  }

  let risk: FingerprintRisk | null = null;
  try {
    risk = await evaluateFingerprintRisk({ env, userId: input.userId ?? "", event, request: input.request,
      isPrivilegedUser: input.userId ? await loadUserHasPrivilegedMfaRole(env, input.userId) : false });
  } catch {
    risk = null;
  }
  if (!risk) {
    reasons.push("risk_evaluation_unavailable");
    await recordDecision(env, input.userId, event.eventId, blocks ? "deny" : "observe", reasons, input.contextPath);
    return blocks ? await refuse(reasons) : pass(reasons);
  }

  try {
    await recordFingerprintObservation({ env, userId: input.userId ?? "", event, risk });
  } catch {
    reasons.push("observation_unavailable");
  }

  await recordDecision(env, input.userId, event.eventId, risk.action, [...risk.reasons, ...reasons], input.contextPath);

  // The owner hears about a bot, tampering, Tor or blocklisted device whether or not it was blocked.
  if (input.userId && isBlockingRisk(risk.reasons)) {
    await alertRiskyLogin(env, { userId: input.userId, request: input.request, reasons: risk.reasons, blocked: blocks });
  }

  const device = { visitorDigest: risk.visitorDigest, trustedDeviceId: risk.trustedDeviceId,
    networkTier: risk.networkTier };
  if (!blocks) return { ...pass([...risk.reasons, ...reasons]), ...device };

  if (risk.action !== "allow" || reasons.includes("observation_unavailable")) {
    if (risk.action === "deny" || !input.userId) {
      return await refuse([...risk.reasons, ...reasons], device);
    }
    // Step-up with the challenge flow: the session issues and SSO issuance
    // stays withheld until a second factor is verified, when the account can
    // complete one or be sent a code. Otherwise it stays fail closed (denied).
    if (input.authenticator) return { ...pass([...risk.reasons, ...reasons]), ...device };
    return { ...await stepUpOutcome(env, input.userId, [...risk.reasons, ...reasons], input.method), ...device };
  }
  return {
    allowed: true,
    action: risk.action,
    reasons: [...risk.reasons, ...reasons],
    ...device,
  };
}

/**
 * The step-up branch of the gate: challenge-eligible when the account has a
 * usable second factor or can be sent a code, otherwise an outright denial. The caller opens the
 * challenge row against the session it is about to issue and annotates the
 * response with `stepUpChallenge` (see src/auth/opaque-routes.ts).
 */
export async function stepUpOutcome(env: Env, userId: string, reasons: string[], method: LoginMethod = "password"): Promise<OpaqueLoginDecision> {
  const own = await usableSecondFactors(env, userId).catch(() => [] as string[]);
  if (own.length > 0) return { allowed: true, action: "step_up", reasons };
  if (isNewDeviceOnly(reasons)) return { allowed: true, action: "allow", reasons };
  // A code answers for the password, never for a sign-in that was a code itself.
  if (method !== "password" || (await riskSecondFactors(env, userId).catch(() => [])).length === 0) {
    return { allowed: false, action: "deny", reasons: [...reasons, "no_second_factor"] };
  }
  return { allowed: true, action: "step_up", reasons };
}
