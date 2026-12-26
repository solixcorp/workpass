/**
 * Session-bound MFA proofs for requireMfa application policies.
 *
 * Enrollment (a configured TOTP, an enrolled hardware token, twoFactorEnabled)
 * is NOT evidence that a session passed a second factor. A proof row binds a
 * successful second-factor verification to the exact session token that
 * performed it; the SSO issuance points require that row before satisfying a
 * policy. Trust-device cookies bypass the Better Auth challenge on later
 * sign-ins and therefore do NOT produce a proof; such sessions must step up
 * through one of the verification endpoints first.
 *
 * Recording points (all fail closed on write failure):
 * - Better Auth /two-factor/verify-totp, /verify-otp, /verify-backup-code
 *   (intercepted in src/audit/auth-middleware.ts; the response carries the
 *   session token for both the sign-in and already-signed-in cases).
 * - /api/mfa/hotp/verify and /api/mfa/duo/verify (result "allow") in
 *   src/mfa/duo-routes.ts — step-up verification inside a live session.
 */

import type { Env } from "../env";
import { writeMfaMethodProof } from "../access/app-opening-store";
import { userHasHotpToken } from "./hotp";
import { APP_MFA_METHODS } from "./app-methods";
import { hasAdaptiveMfaExemption, hasPrivilegedMfaRole } from "../security/pre-auth-network-gate";
import { liveSessionAt } from "../security/session-policy";
import { heldSecondFactors } from "./policy";
import { hasApprovalDevice } from "./push-store";

/** Minimal structural view of a Better Auth getSession result. */
export interface MfaCheckedSession {
  user: { id: string };
  session?: { token?: unknown } | null;
}

const PROOF_TOKEN_MAX_LENGTH = 512;

function proofSessionToken(session: MfaCheckedSession): string | null {
  const token = session.session?.token;
  return typeof token === "string" && token.length > 0 && token.length <= PROOF_TOKEN_MAX_LENGTH
    ? token
    : null;
}

/** Record a proof: THIS session token belongs to THIS user and verified a second factor. */
export async function recordSessionMfaProof(env: Env, sessionToken: string, userId: string, method?: string): Promise<boolean> {
  if (!sessionToken || sessionToken.length > PROOF_TOKEN_MAX_LENGTH || !userId) return false;
  // A second code to a mailbox or a phone adds nothing to a sign-in that rests on one.
  if (!["totp", "push", "hotp", "duo", "passkey"].includes(method ?? "") && method !== undefined && await sessionOpenedByCode(env, sessionToken)) return false;
  try {
    const now = Date.now();
    const recordedMethod = (APP_MFA_METHODS as readonly string[]).includes(method ?? "") ? method! : "unknown";
    await env.DB.prepare(
      `INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (session_token) DO UPDATE SET
         methods = CASE WHEN session_mfa_proofs.user_id != excluded.user_id THEN excluded.methods
           WHEN instr(',' || session_mfa_proofs.methods || ',', ',' || excluded.methods || ',') > 0 THEN session_mfa_proofs.methods
           ELSE session_mfa_proofs.methods || ',' || excluded.methods END,
         user_id = excluded.user_id,
         verified_at = excluded.verified_at`,
    ).bind(sessionToken, userId, new Date(now).toISOString(), recordedMethod).run();
    await writeMfaMethodProof(env, sessionToken, userId, recordedMethod, now).run().catch((error: unknown) => {
      if (!(error instanceof Error) || !/no such table: session_mfa_method_proofs\b/i.test(error.message)) throw error;
    });
    // Never satisfy another independent session's challenge.
    try {
      const { satisfyPendingStepUpChallenges } = await import("../security/step-up");
      // A passkey proof answers an app policy, never the separate risk gate.
      if (method !== "passkey") await satisfyPendingStepUpChallenges(env, userId, sessionToken);
    } catch {
      // Record-keeping only; the proof itself remains the durable evidence.
    }
    return true;
  } catch {
    return false;
  }
}

/** Record that a session was opened by a code sent to a mailbox or a phone, not by a password or a passkey. */
export async function recordSessionFirstFactor(env: Env, sessionToken: string, userId: string, method: "email" | "sms"): Promise<boolean> {
  if (!sessionToken || sessionToken.length > PROOF_TOKEN_MAX_LENGTH || !userId) return false;
  try {
    const result = await env.DB.prepare("INSERT INTO session_first_factors (session_token, user_id, method, created_at) VALUES (?, ?, ?, ?)")
      .bind(sessionToken, userId, method, new Date().toISOString()).run();
    return result.meta.changes === 1;
  } catch {
    return false;
  }
}

/** Was it? Not being able to tell counts as yes; before the table exists no such session does. */
export async function sessionOpenedByCode(env: Env, sessionToken: string): Promise<boolean> {
  try {
    return (await env.DB.prepare("SELECT 1 AS present FROM session_first_factors WHERE session_token = ?").bind(sessionToken).first()) !== null;
  } catch (error) {
    return !/no such table/i.test(error instanceof Error ? error.message : "");
  }
}

/** The recorded proof for a session token, if any. */
export async function getSessionMfaProof(
  env: Env,
  sessionToken: string,
  strict = false,
): Promise<{ userId: string; verifiedAt: string; methods: string[] } | null> {
  if (!sessionToken || sessionToken.length > PROOF_TOKEN_MAX_LENGTH) return null;
  const row = await env.DB.prepare(
    "SELECT user_id AS userId, verified_at AS verifiedAt, methods FROM session_mfa_proofs WHERE session_token = ?",
  ).bind(sessionToken).first<{ userId: string; verifiedAt: string; methods: string }>().catch((error) => { if (strict) throw error; return null; });
  if (!row) return null;
  return { userId: row.userId, verifiedAt: row.verifiedAt, methods: (row.methods ?? "unknown").split(",") };
}

/**
 * The requireMfa gate shared by every SSO issuance point: the ACTING session
 * must carry its own verification proof. This deliberately checks the proof
 * rows, not enrollment flags, and denies stale or mismatched records.
 */
export async function sessionSatisfiesRequireMfa(env: Env, session: MfaCheckedSession, requiredMethods: string[] = []): Promise<boolean> {
  const sessionToken = proofSessionToken(session);
  if (!sessionToken) return false;
  const proof = await getSessionMfaProof(env, sessionToken);
  return proof !== null && proof.userId === session.user.id &&
    (requiredMethods.length === 0 || requiredMethods.some((method) => proof.methods.includes(method)));
}

/** The factor sign-in asks for: verified in this session, or something still takes its place (see hasAdaptiveMfaExemption). */
export async function sessionSatisfiesBaselineMfa(env: Env, session: MfaCheckedSession & { user: { id: string; role?: unknown } }, request: Request | null): Promise<boolean> {
  return (await baselineMfaState(env, session, request)) === "satisfied";
}

export async function baselineMfaState(env: Env, session: MfaCheckedSession & { user: { id: string; role?: unknown } }, request: Request | null):
  Promise<"satisfied" | "unverified" | "privileged_passkey"> {
  const token = proofSessionToken(session);
  const privileged = hasPrivilegedMfaRole(session.user.role);
  const proof = token && await getSessionMfaProof(env, token);
  if (proof && proof.userId === session.user.id) {
    if (privileged && proof.methods.every((method) => method === "passkey")) {
      const { usableSecondFactors } = await import("../security/step-up");
      const methods = await usableSecondFactors(env, session.user.id, token);
      if (heldSecondFactors(methods).length > 0 || await hasApprovalDevice(env, session.user.id)) return "privileged_passkey";
    }
    return "satisfied";
  }
  return !privileged && await hasAdaptiveMfaExemption(env, token, session.user.id, request) ? "satisfied" : "unverified";
}

/** How long a password or second-factor reverification stays valid for adding a factor. */
export const ENROLL_GATE_TTL_MS = 10 * 60 * 1000;

export interface EnrollGateState {
  passwordOk: boolean;
  secondOk: boolean;
  /** "existing": a factor the account already holds must be verified. "email": none exists, so a one-time code is the minimum. */
  secondMode: "existing" | "email";
}

/**
 * Where the acting session stands on the reverification needed to add a
 * factor: a fresh password proof AND a fresh second verification. Throws on
 * storage failure so callers fail closed.
 */
export async function enrollGateState(env: Env, session: MfaCheckedSession): Promise<EnrollGateState> {
  const token = proofSessionToken(session);
  const userId = session.user.id;
  const none: EnrollGateState = { passwordOk: false, secondOk: false, secondMode: "email" };
  if (!token) return none;
  const fresh = (at: number | null | undefined) => typeof at === "number" && Date.now() - at <= ENROLL_GATE_TTL_MS && at <= Date.now() + 5000;
  const gate = await env.DB.prepare("SELECT user_id AS userId, password_at AS passwordAt, second_at AS secondAt FROM mfa_enroll_gates WHERE session_token = ?")
    .bind(token).first<{ userId: string; passwordAt: number | null; secondAt: number | null }>();
  const ownGate = gate && gate.userId === userId ? gate : null;

  const user = await env.DB.prepare('SELECT "twoFactorEnabled" AS enabled FROM "user" WHERE id = ?')
    .bind(userId).first<{ enabled: number | boolean | null }>();
  if (!user) return none;
  const passkey = await env.DB.prepare('SELECT id FROM "passkey" WHERE "userId" = ? LIMIT 1')
    .bind(userId).first<{ id: string }>();
  const { usableSecondFactors } = await import("../security/step-up");
  const { duoConfig } = await import("./duo");
  const hasExisting = Boolean(user.enabled) || Boolean(passkey) || await userHasHotpToken(env, userId)
    || (await usableSecondFactors(env, userId)).length > 0 || Boolean(duoConfig(env));

  let secondOk = false;
  if (hasExisting) {
    const proof = await getSessionMfaProof(env, token, true);
    secondOk = proof?.userId === userId && fresh(Date.parse(proof.verifiedAt));
  } else {
    secondOk = fresh(ownGate?.secondAt);
  }
  return { passwordOk: fresh(ownGate?.passwordAt), secondOk, secondMode: hasExisting ? "existing" : "email" };
}

/**
 * Adding any second factor needs this session to have just re-proved the
 * account password and a second verification (an existing factor, or a
 * one-time code when the account has none). Checked again at confirmation.
 */
export async function mayEnrollFactor(env: Env, session: MfaCheckedSession): Promise<boolean> {
  try {
    const token = proofSessionToken(session);
    if (!token) return false;
    const { getStepUpChallenge } = await import("../security/step-up");
    const challenge = await getStepUpChallenge(env, token, true);
    if (challenge.state === "pending" || challenge.state === "expired") return false;
    const state = await enrollGateState(env, session);
    return state.passwordOk && state.secondOk;
  } catch {
    return false;
  }
}

/** Remove proofs whose backing session can no longer be active. */
export async function cleanupSessionMfaProofs(env: Env, now = new Date()): Promise<void> {
  try {
    const exemptionsTable = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'session_adaptive_mfa_exemptions'",
    ).first<{ name: string }>();
    if (exemptionsTable) {
      await env.DB.prepare(`DELETE FROM session_adaptive_mfa_exemptions WHERE expires_at <= ? OR NOT EXISTS
        (SELECT 1 FROM "session" s WHERE s.token = session_adaptive_mfa_exemptions.session_token
         AND s."userId" = session_adaptive_mfa_exemptions.user_id)`).bind(now.toISOString()).run();
    }
  } catch { /* Older databases may not have the exemption table yet. */ }
  const table = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'session_mfa_proofs'",
  ).first<{ name: string }>();
  if (!table) return;
  await env.DB.prepare(`DELETE FROM session_mfa_proofs WHERE verified_at < ?1 AND NOT EXISTS (
    SELECT 1 FROM "session" s WHERE s.token = session_mfa_proofs.session_token
    AND s.userId = session_mfa_proofs.user_id AND ${liveSessionAt})`)
    .bind(new Date(now.getTime() - 31 * 24 * 60 * 60 * 1000).toISOString(), now.toISOString(), now.getTime())
    .run();
}

/**
 * Status endpoint support (display only, never a gate): does the user have a
 * second factor enrolled?
 */
export async function userHasSecondFactorEnrolled(env: Env, userId: string): Promise<boolean> {
  return await userHasHotpToken(env, userId);
}
