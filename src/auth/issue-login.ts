/**
 * From a proven credential to a session: where the person is, the second factor
 * that is still owed, the cookies and the records. The password (OPAQUE) and the
 * emailed or texted code end here, so neither can skip a step of the other.
 */

import type { Context } from "hono";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { noteAuditSession } from "../audit/request-context";
import { heldSecondFactors, loginRequiresSecondFactor, owedFactorReason, workpassMfaRequired } from "../mfa/policy";
import { recordSessionFirstFactor, recordSessionMfaProof } from "../mfa/second-factor";
import { policyClientIp } from "../policies/password-entry";
import { recordReputationOutcome } from "../policies/reputation";
import { locationGate, notifyLocationDenied } from "../security/location-gate";
import { deviceRiskReasons, evaluateAdaptiveMfaExemption, hasPrivilegedMfaRole, recordAdaptiveMfaExemption, type HeldExemption } from "../security/pre-auth-network-gate";
import { alertRiskyLogin, type RiskyLogin } from "../security/risky-login-alert";
import { bindSessionNetwork } from "../security/session-geo-binding";
import { getStepUpChallenge, isTrustableChallenge, openStepUpChallenge, riskSecondFactors, usableSecondFactors } from "../security/step-up";
import { stepUpUiFor } from "../security/step-up-ui";
import { recordLogin } from "../users/login-history";
import { linkDeviceCheck } from "../security/device-check-history";
import { createAuth } from "./config";
import { opaqueLoginCookies, rememberLogin, shortSessionExpiry } from "./login-session";
import type { OpaqueLoginDecision } from "./opaque-login";

export interface ProvenLogin {
  userId: string;
  /** What proved it. Kept with the sign-in, and for a code with the session too. */
  method: "password" | "email" | "sms";
  /** The authenticator app was checked along with it, so no second factor is owed. */
  authenticator?: boolean;
  gate: OpaqueLoginDecision;
  rememberMe: unknown;
  requestPath: string;
  eventType: string;
  /** The caller's own words for "could not be done". */
  unavailable: () => Response;
}

const ipOf = (context: Context<{ Bindings: Env }>) =>
  context.req.header("cf-connecting-ip") ?? context.req.header("x-forwarded-for")?.split(",")[0]?.trim() ?? "127.0.0.1";

/**
 * A code sent to a mailbox or a phone, and nothing else, does not open every
 * account. Whoever owes a second factor must be able to show one that is not a
 * code of the same kind, and an administrator, a delegated one too, always owes
 * one. Someone without it still has the password.
 */
async function codeNeedsSecond(env: Env, userId: string, risky: boolean): Promise<{ owed: boolean; methods: string[] }> {
  const user = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1').bind(userId).first<{ role: string | null }>();
  if (!user) throw new Error("The account could not be read");
  const usable = await usableSecondFactors(env, userId);
  const methods = usable.filter((method) => method !== "otp");
  const owed = risky || hasPrivilegedMfaRole(user.role) || heldSecondFactors(usable).length > 0 || await workpassMfaRequired(env, user);
  return { owed, methods: heldSecondFactors(methods).length > 0 ? methods : [] };
}

export async function issueLogin(context: Context<{ Bindings: Env }>, login: ProvenLogin): Promise<Response> {
  const { env } = context;
  const { userId, gate, requestPath } = login;
  const audit = (outcome: "success" | "failure", extra: Record<string, unknown> = {}) => insertAuditEvent(env, {
    id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId, event_type: login.eventType,
    outcome, request_path: requestPath, client_ip: ipOf(context), ...extra,
  });

  // A bot, Tor or a blocklisted address that came this far: the owner hears how it ended.
  const alert = (outcome: RiskyLogin["outcome"], locationDenied = false) => alertRiskyLogin(env, { userId, from: context.req.raw, outcome,
    reasons: locationDenied ? ["location_denied"] : gate.unchecked ? ["device_unchecked"] : gate.reasons, visitorDigest: gate.visitorDigest ?? null,
    proof: login.method, riskDetected: locationDenied || gate.action === "step_up" || deviceRiskReasons(gate.reasons).length > 0,
    ...(login.authenticator ? { second: "인증 앱" } : {}) });

  // Where the sign-in comes from: after the proof succeeded, so the reason may be named.
  const place = await locationGate(env, { request: context.req.raw, userId, path: requestPath });
  if (!place.allowed) {
    await notifyLocationDenied(env, userId);
    await alert("blocked", true);
    return context.json({ error: "Sign-in is not allowed from this location", code: "location_denied" }, 403);
  }

  const risky = gate.action === "step_up";
  // Why the factor is owed comes first, it words the screen. What the device check found stands beside
  // it also where it blocks nothing: the screen offers to trust the browser only when there is nothing.
  const askedBecause = async () => [await owedFactorReason(env, userId), ...deviceRiskReasons(gate.reasons)];
  let owed: { reasons: string[]; methods: string[] } | null = null;
  let exempt: HeldExemption | null = null;
  if (login.method !== "password") {
    const second = await codeNeedsSecond(env, userId, risky).catch(() => null);
    if (!second) return login.unavailable();
    if (second.owed && second.methods.length === 0) {
      await audit("failure").catch(() => undefined);
      await alert("blocked");
      return context.json({ error: "이 계정은 코드만으로 로그인할 수 없어요. 비밀번호로 로그인하세요.", code: "code_not_enough" }, 403);
    }
    if (second.owed) owed = { reasons: risky ? gate.reasons : await askedBecause(), methods: second.methods };
  } else if (!login.authenticator) {
    // A required second factor the account already has is asked for right here.
    // Only here can the company network or a trusted device stand in for it: a
    // code by email or text message never opens an account that owes more.
    let required = false;
    if (!risky) {
      const wanted = await loginRequiresSecondFactor(env, userId).catch(() => null);
      if (wanted === null) return login.unavailable();
      if (wanted) {
        const exemption = await evaluateAdaptiveMfaExemption(env, { userId, request: context.req.raw, trustedDeviceId: gate.trustedDeviceId,
          riskAction: "allow", riskReasons: gate.reasons, networkTier: gate.networkTier });
        if (exemption.exempt) exempt = exemption;
        else required = true;
      }
    }
    if (risky || required) {
      owed = { reasons: required ? await askedBecause() : gate.reasons, methods: await (required ? usableSecondFactors : riskSecondFactors)(env, userId).catch(() => [] as string[]) };
    }
  }

  const auth = await createAuth(env).$context;
  const user = await auth.internalAdapter.findUserById(userId);
  if (!user) return login.unavailable();
  const rememberMe = rememberLogin(env, login.rememberMe);
  const userAgent = context.req.header("user-agent");
  const createdAt = new Date();
  const session = await auth.internalAdapter.createSession(userId, !rememberMe, {
    ipAddress: ipOf(context),
    ...(userAgent ? { userAgent: userAgent.slice(0, 512) } : {}),
    ...(!rememberMe ? { createdAt, expiresAt: shortSessionExpiry(createdAt) } : {}),
  }, !rememberMe);
  if (!session) return login.unavailable();

  // What the session rests on is written down before its cookie leaves. SSO
  // issuance stays withheld until an owed factor is verified; a record that
  // cannot be written ends the session again.
  let stepUp: { methods: string[]; expiresAt: string | null; reasons: string[] } | null = null;
  const recorded = await (async () => {
    if (login.method !== "password" && !await recordSessionFirstFactor(env, session.token, userId, login.method)) return false;
    if (login.authenticator && !await recordSessionMfaProof(env, session.token, userId, "totp")) return false;
    if (!owed) return true;
    if (owed.methods.length === 0) return false;
    if (!await openStepUpChallenge({ env, sessionToken: session.token, userId, reasons: owed.reasons, requestPath })) return false;
    const challenge = await getStepUpChallenge(env, session.token);
    stepUp = { methods: owed.methods, expiresAt: challenge.expiresAt, reasons: challenge.reasons };
    return true;
  })().catch(() => false);
  if (!recorded) {
    await env.DB.prepare('DELETE FROM "session" WHERE token = ?').bind(session.token).run().catch(() => {});
    await audit("failure").catch(() => undefined);
    if (risky && owed?.methods.length === 0) await alert("blocked");
    return login.unavailable();
  }

  await bindSessionNetwork({ env, sessionToken: session.token, userId, request: context.req.raw,
    ...(gate.visitorDigest ? { visitorDigest: gate.visitorDigest } : {}) }).catch(() => false);
  if (exempt) await recordAdaptiveMfaExemption(env, session.token, userId, exempt);

  const cookies = await opaqueLoginCookies({ ...auth, newSession: { session, user } }, context.req.raw.headers, !rememberMe);
  noteAuditSession(user, session, true);
  await audit("success", { event_context: { rememberMe, ...(login.method === "password" ? {} : { method: login.method }), ...(login.authenticator ? { authenticator: true } : {}) } });
  // Before the sign-in is recorded: a risky one is not told a second time as a new device.
  const told = await alert(stepUp ? "waiting" : "signed_in");
  const loginId = await recordLogin(env, context.req.raw, userId, login.method, session.token, gate.visitorDigest, told);
  const annotation = stepUp as { methods: string[]; expiresAt: string | null; reasons: string[] } | null;
  await linkDeviceCheck(env, gate.deviceCheckId, loginId, session.token, annotation !== null);
  await recordReputationOutcome(env, policyClientIp(context.req.raw), userId, true).catch(() => undefined);
  const headers = new Headers({ "Cache-Control": "no-store", "Content-Type": "application/json" });
  for (const cookie of cookies.getSetCookie()) headers.append("Set-Cookie", cookie);
  return new Response(JSON.stringify({
    token: session.token,
    ...(annotation ? { stepUpChallenge: {
      required: true,
      methods: annotation.methods,
      expiresAt: annotation.expiresAt,
      trustable: isTrustableChallenge(annotation.reasons),
      ui: await stepUpUiFor(env, userId, annotation.methods, annotation.reasons, {
        phoneHintForSession: login.method === "password" ? session.token : undefined,
      }),
    } } : {}),
  }), { status: 200, headers });
}
