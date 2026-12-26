import type { Env } from "../env";
import type { AuthInstance } from "../auth/config";
import { updateAuditEvent, insertAuditEvent } from "../audit/store";
import { noteAuditSession, reportRequestFailure } from "../audit/request-context";
import { getSessionMfaProof, recordSessionMfaProof } from "../mfa/second-factor";
import { heldSecondFactors, loginRequiresSecondFactor } from "../mfa/policy";
import { stepUpUiFor } from "./step-up-ui";
import { enforceLocationAfterPasskeyLogin } from "./location-gate";
import { bindSessionNetwork } from "./session-geo-binding";
import { alertRiskyLogin } from "./risky-login-alert";
import { evaluateAdaptiveMfaExemption, evaluatePreAuthNetworkGate, hasPrivilegedMfaRole, loadUserHasPrivilegedMfaRole, recordAdaptiveMfaExemption } from "./pre-auth-network-gate";
import { evaluateLoginSurface, loginRuntimeFromRequest, policyClientIp } from "../policies/password-entry";
import { recordReputationOutcome } from "../policies/reputation";
import { sentByAnotherSite, sentByOwnPage } from "./request-origin";
import {
  getStepUpChallenge,
  openStepUpChallenge,
  stepUpChallengeTtlSeconds,
  riskSecondFactors,
  usableSecondFactors,
} from "./step-up";
import {
  claimAndConsumeFingerprintEvent,
  consumeFingerprintLookupBudget,
  evaluateFingerprintRisk,
  fingerprintBlocksSignIn,
  fingerprintMode,
  type FingerprintRisk,
  isNewDeviceOnly,
  recordFingerprintObservation,
  verifyFingerprintEvent,
} from "./fingerprint";
import { evaluateFallbackRisk, openIdDigest, readOpenId } from "./device-check-fallback";
import { recordDeviceCheck } from "./device-check-history";
import { applyLoginTrust, persistLoginResponse } from "./session-lifetime";
import { requestBrowserId } from "./browser-device";
import { fallbackState } from "./device-check-usage";
import { owedChallenge, sessionChallengeMethods } from "./owed-factor";

const PASSKEY_LOGIN_PATH = "/api/auth/passkey/verify-authentication";

const riskLoginPaths = new Set([
  "/api/auth/sign-in/email",
  "/api/auth/sign-in/username",
  "/api/auth/passkey/verify-authentication",
]);

// --- Step-up challenge (docs/security/device-risk-and-trust.md) -----------
/**
 * Second-factor verification points record session-bound proofs and satisfy
 * open challenges; the SSO issuance gate below refuses a flagged session
 * until then.
 *
 * Gate order (fail closed):
 * 1. the acting session carries a durable MFA proof → the risk decision was
 *    answered; never challenge a verified session twice,
 * 2. an open, unexpired challenge exists → re-present it,
 * 3. a challenge was satisfied within the retention window → allow,
 * 4. no requirement yet → issue one only when the account can complete it;
 *    otherwise fail closed as before.
 */
type StepUpGate =
  | { action: "allow" }
  | { action: "challenge"; methods: string[] }
  | { action: "deny"; methods: string[] };

type LoginChallenge = { methods: string[]; expiresAt: string | null; reasons?: string[] };

interface ActingSession {
  user: { id: string };
  session?: { token?: unknown } | null;
}

function actingSessionToken(session: ActingSession | null): string | null {
  const token = session?.session?.token;
  return typeof token === "string" && token.length > 0 && token.length <= 512 ? token : null;
}

async function evaluateStepUpGate(env: Env, session: ActingSession): Promise<StepUpGate> {
  const sessionToken = actingSessionToken(session);
  if (sessionToken) {
    const proof = await getSessionMfaProof(env, sessionToken).catch(() => null);
    // A passkey sign-in is recorded as a proof for apps that ask for one, but it is the very
    // sign-in this gate is judging, so it cannot answer the risk challenge by itself.
    if (proof && proof.methods.some((method) => method !== "passkey")) return { action: "allow" };
    const challenge = await getStepUpChallenge(env, sessionToken);
    if (challenge.state === "satisfied") return { action: "allow" };
    if (challenge.state === "pending" || challenge.state === "expired") {
      return { action: "challenge", methods: await riskSecondFactors(env, session.user.id, sessionToken) };
    }
  }
  // No requirement bound to this session: challenge only when the account can
  // actually complete the second factor.
  const methods = await riskSecondFactors(env, session.user.id, sessionToken);
  if (methods.length === 0) return { action: "deny", methods: [] };
  return { action: "challenge", methods };
}

/** 403 body presenting the challenge; fail closed when it cannot be recorded. */
async function stepUpChallengeResponseForSession(input: {
  env: Env;
  session: ActingSession;
  reasons: string[];
  requestPath: string;
  gate: StepUpGate;
}): Promise<Response> {
  const sessionToken = actingSessionToken(input.session);
  if (input.gate.action === "deny" || !sessionToken) {
    return Response.json(
      { error: "Additional verification is required before continuing" },
      { status: 403 },
    );
  }
  const methods = input.gate.action === "challenge" ? input.gate.methods : [];
  const opened = await openStepUpChallenge({
    env: input.env,
    sessionToken,
    userId: input.session.user.id,
    reasons: input.reasons,
    requestPath: input.requestPath,
  }).catch(() => false);
  if (!opened) {
    return Response.json({ error: "Step-up verification is unavailable" }, { status: 503 });
  }
  const challenge = await getStepUpChallenge(input.env, sessionToken);
  return Response.json(
    {
      error: "Additional verification is required before continuing",
      challenge: { required: true, methods, expiresAt: challenge.expiresAt, ui: await stepUpUiFor(input.env, input.session.user.id, methods) },
    },
    { status: 403 },
  );
}

/** Attach `stepUpChallenge` to a JSON response; non-JSON bodies pass through. */
async function annotateStepUpChallenge(
  env: Env,
  userId: string,
  sessionToken: string | null,
  response: Response,
  { methods, expiresAt, reasons }: LoginChallenge,
): Promise<Response> {
  try {
    const body = await response.clone().json();
    if (!body || typeof body !== "object" || Array.isArray(body)) return response;
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    headers.set("Cache-Control", "no-store");
    return new Response(
      JSON.stringify({
        ...(body as Record<string, unknown>),
        stepUpChallenge: { required: true, methods, expiresAt, ui: await stepUpUiFor(env, userId, methods, reasons, {
          phoneHintForSession: response.ok ? sessionToken ?? undefined : undefined,
        }) },
      }),
      { status: response.status, statusText: response.statusText, headers },
    );
  } catch {
    return response;
  }
}


/**
 * Only a passkey assertion that was complete and did not verify says anything
 * about its sender. A lapsed challenge, a passkey that was removed here or a
 * body that is no assertion at all does not.
 */
async function passkeyProofFailed(body: unknown, response: Response): Promise<boolean> {
  try {
    const { response: assertion } = body as { response?: { id?: unknown; rawId?: unknown; type?: unknown; response?: Record<string, unknown> } };
    const filled = (value: unknown) => typeof value === "string" && value.length > 0;
    if (!assertion || !filled(assertion.id) || !filled(assertion.rawId) || assertion.type !== "public-key" ||
      !["clientDataJSON", "authenticatorData", "signature"].every((name) => filled(assertion.response?.[name]))) return false;
    const { code } = await response.clone().json() as { code?: unknown };
    return code === "AUTHENTICATION_FAILED";
  } catch {
    return false;
  }
}

export function isFingerprintRiskLogin(path: string): boolean {
  return riskLoginPaths.has(path);
}

/**
 * A browser that opens the authorize address cannot carry a device event. Send
 * it to the page that collects one (and, when asked, a second factor) and
 * back, instead of showing it raw JSON. Only page navigations are redirected.
 */
export function deviceCheckRedirect(env: Env, request: Request, challenge = false): Response | null {
  const isPage = request.method === "GET" &&
    (request.headers.get("sec-fetch-mode") === "navigate" || (request.headers.get("accept") ?? "").includes("text/html"));
  if (!isPage) return null;
  const next = new URL(request.url);
  next.searchParams.delete("fingerprint_event_id");
  const target = new URL("/verify-device", env.AUTH_BASE_URL);
  target.searchParams.set("next", `${next.pathname}${next.search}`);
  if (challenge) target.searchParams.set("challenge", "1");
  return new Response(null, { status: 302, headers: { Location: target.toString(), "Cache-Control": "no-store" } });
}

/** How long an authenticator code goes on answering for the device it was typed on. */
const AUTHENTICATOR_ANSWER_MS = 24 * 60 * 60 * 1000;

export async function answeredWithAuthenticator(env: Env, session: ActingSession): Promise<boolean> {
  const token = actingSessionToken(session);
  if (!token) return false;
  const proof = await getSessionMfaProof(env, token).catch(() => null);
  if (!proof || proof.userId !== session.user.id) return false;
  const answered = ["totp", "push"].filter((method) => proof.methods.includes(method));
  if (!answered.length) return false;
  const { results } = await env.DB.prepare(`SELECT method, verified_at FROM session_mfa_method_proofs
    WHERE session_token = ? AND user_id = ? AND method IN ('totp', 'push')`).bind(token, session.user.id).all<{ method: string; verified_at: number }>();
  return answered.some((method) => {
    const at = results.find((row) => row.method === method)?.verified_at;
    const age = Date.now() - (at ?? (method === "totp" ? Date.parse(proof.verifiedAt) : NaN));
    return age >= 0 && age < AUTHENTICATOR_ANSWER_MS;
  });
}

export async function handleFingerprintRiskLogin(
  request: Request,
  env: Env,
  auth: AuthInstance,
  eventType: string,
  onDevice?: (seen: { visitorDigest: string | null; told: boolean; deviceCheckId?: string | null; owesFactor?: boolean }) => void,
  rememberMe = false,
): Promise<Response> {
  if (sentByAnotherSite(env, request.headers)) return Response.json({ error: "Invalid origin" }, { status: 403 });
  const mode = fingerprintMode(env);
  // The verdict is still read and recorded; it only refuses or challenges when blocking is on.
  const enforcing = fingerprintBlocksSignIn(env);
  const path = new URL(request.url).pathname;
  const auditId = crypto.randomUUID();

  try {
    await insertAuditEvent(env, {
      id: auditId,
      actor_user_id: null,
      target_user_id: null,
      event_type: eventType,
      outcome: "started",
      request_path: path,
    });
  } catch (error) {
    reportRequestFailure(error, "audit_write_failed");
    return Response.json({ error: "Audit event could not be recorded" }, { status: 503 });
  }

  const pre = await evaluatePreAuthNetworkGate(env, request, { enforceDefaultIpReputation: false });
  if (!pre.allowed) {
    await finalizeAudit(env, auditId, null, null, "failure");
    return Response.json({ error: "Authentication could not be completed" }, { status: 403 });
  }
  let eventId: string | null = null;
  let browserId: unknown;
  try {
    const body = (await request.clone().json()) as {
      fingerprint?: { event_id?: unknown; sealed_result?: unknown; browser_id?: unknown };
    } | null;
    const fingerprint = body?.fingerprint;
    if (fingerprint && typeof fingerprint === "object") {
      if (typeof fingerprint.event_id === "string") eventId = fingerprint.event_id;
      browserId = fingerprint.browser_id;
      if (fingerprint.sealed_result !== undefined) {
        await finalizeAudit(env, auditId, null, null, "failure");
        return Response.json(
          { error: "Sealed Fingerprint results are not configured; use event_id" },
          { status: 400 },
        );
      }
    }
  } catch {
    // Better Auth will return its regular malformed-body response.
  }

  let verifiedEvent = null;
  let signalError: string | null = null;
  let eventClaimed = false;
  // Step-up challenge opened in enforce mode for this login, annotated onto
  // the final response when the audit finalizes successfully.
  let pendingStepUpAnnotation: LoginChallenge | null = null;
  // The month's Fingerprint allowance is used up (the server's own count): a sign-in without an event is checked
  // with the open-source id instead, under the same rules (src/security/device-check-fallback.ts).
  let openDigest: string | null = null;
  const fallback = mode !== "disabled" && !eventId && await fallbackState(env).then((state) => state.active, () => false);
  if (fallback) {
    const open = readOpenId(browserId);
    if ("id" in open) openDigest = await openIdDigest(env, open.id);
    else signalError = open.reason;
    if (enforcing && !openDigest) {
      await finalizeAudit(env, auditId, null, null, "failure");
      const decisionRecorded = await writeRiskDecision(env, null, null, "deny", [signalError ?? "open_id_missing"], path);
      if (!decisionRecorded) {
        return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
      }
      return Response.json({ error: "Additional device verification is required" }, { status: 403 });
    }
  } else if (mode !== "disabled") {
    let withinBudget = false;
    try {
      withinBudget = await consumeFingerprintLookupBudget({ env, request, limit: 10 });
    } catch {
      signalError = "lookup_budget_unavailable";
    }
    if (!withinBudget) {
      signalError = signalError ?? "lookup_rate_limited";
    }

    const verification = withinBudget
      ? await verifyFingerprintEvent({ env, request, eventId })
      : { event: null, error: "provider_unavailable" as const };
    if (withinBudget && verification.event) {
      verifiedEvent = verification.event;
    } else if (withinBudget) {
      signalError = verification.error ?? "invalid_event";
    }

    if (enforcing && !verifiedEvent) {
      await finalizeAudit(env, auditId, null, null, "failure");
      const decisionRecorded = await writeRiskDecision(
        env,
        null,
        eventId,
        "deny",
        [signalError ?? "missing_event"],
        path,
      );
      if (!decisionRecorded) {
        return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
      }
      return Response.json(
        { error: "Additional device verification is required" },
        { status: 403 },
      );
    }

    if (verifiedEvent) {
      try {
        eventClaimed = await claimAndConsumeFingerprintEvent({
          env,
          eventId: verifiedEvent.eventId,
          context: path,
        });
        if (!eventClaimed) signalError = "replayed_event";
      } catch {
        signalError = "event_claim_unavailable";
      }
      if (enforcing && !eventClaimed) {
        await finalizeAudit(env, auditId, null, null, "failure");
        const decisionRecorded = await writeRiskDecision(
          env,
          null,
          verifiedEvent.eventId,
          "deny",
          [signalError ?? "replayed_event"],
          path,
        );
        if (!decisionRecorded) {
          return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
        }
        return Response.json({ error: "Additional device verification is required" }, { status: 403 });
      }
    }

  }

  let authResponse: Response;
  // Read once more when a passkey does not verify.
  const assertion = path === PASSKEY_LOGIN_PATH ? await request.clone().json().catch(() => null) as unknown : null;
  try {
    authResponse = await auth.handler(request);
  } catch (error) {
    reportRequestFailure(error, "auth_handler_failed");
    await finalizeAudit(env, auditId, null, null, "failure");
    return Response.json({ error: "Authentication operation failed" }, { status: 500 });
  }

  const authSucceeded = authResponse.ok ||
    (authResponse.status >= 300 && authResponse.status < 400);
  if (!authSucceeded) {
    await finalizeAudit(env, auditId, null, null, "failure");
    // Plaintext logins are counted by the better-auth after-hook; a failed
    // passkey assertion names no account, so only the source IP moves.
    if (path === PASSKEY_LOGIN_PATH && sentByOwnPage(env, request.headers) && await passkeyProofFailed(assertion, authResponse)) {
      await recordReputationOutcome(env, policyClientIp(request), null, false).catch(() => undefined);
    }
    if (mode !== "disabled" && signalError) {
      await writeRiskDecision(env, null, eventId, "observe", [signalError], path);
    }
    return authResponse;
  }

  let responseBody: Record<string, unknown> = {};
  try {
    const value = await authResponse.clone().json();
    if (value && typeof value === "object") responseBody = value as Record<string, unknown>;
  } catch {
    // A successful interactive login should include user/session data, but do not log response material.
  }
  const userValue = responseBody.user;
  let userId = userValue && typeof userValue === "object" &&
    typeof (userValue as { id?: unknown }).id === "string"
    ? (userValue as { id: string }).id
    : null;
  const sessionValue = responseBody.session;
  let sessionToken = typeof responseBody.token === "string"
    ? responseBody.token
    : sessionValue && typeof sessionValue === "object" &&
        typeof (sessionValue as { token?: unknown }).token === "string"
      ? (sessionValue as { token: string }).token
      : null;

  if ((mode !== "disabled" || path === "/api/auth/passkey/verify-authentication") && authSucceeded && (!sessionToken || !userId)) {
    try {
      const sessionFromCookie = await findNewSessionFromResponse(env, authResponse);
      sessionToken = sessionToken ?? sessionFromCookie?.token ?? null;
      userId = userId ?? sessionFromCookie?.userId ?? null;
    } catch (error) {
      if (enforcing) {
        reportRequestFailure(error, "device_risk_unavailable");
        if (sessionToken) await revokeNewSession(env, sessionToken);
        await finalizeAudit(env, auditId, userId, null, "failure");
        return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
      }
      signalError = signalError ?? "session_lookup_unavailable";
    }
  }

  if (path === "/api/auth/passkey/verify-authentication") {
    try {
      const issued = await findNewSessionFromResponse(env, authResponse);
      if (issued) {
        sessionToken = issued.token;
        userId = issued.userId;
      } else if (sessionToken) {
        const stored = await env.DB.prepare('SELECT token, "userId" FROM "session" WHERE token = ? LIMIT 1')
          .bind(sessionToken).first<{ token: string; userId: string }>();
        if (!stored || (userId && stored.userId !== userId)) throw new Error("Session mismatch");
        userId = stored.userId;
      }
    } catch (error) {
      reportRequestFailure(error, "auth_handler_failed");
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Session verification is unavailable" }, { status: 503 });
    }
    if (!userId || !sessionToken) {
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Session verification is unavailable" }, { status: 503 });
    }
    const denied = await enforceLocationAfterPasskeyLogin(env, request, authResponse, userId, path, sessionToken);
    if (denied) {
      await finalizeAudit(env, auditId, userId, null, "failure");
      return denied;
    }
    // `login` policy bindings (docs/design/authentik-policies.md) apply to
    // every sign-in, not only the plaintext one better-auth hooks see. The
    // session already exists, so a denial revokes it; the caller learns only
    // that sign-in failed. An evaluation error fails closed.
    const surface = await evaluateLoginSurface(env, userId, loginRuntimeFromRequest(request, path, "passkey"))
      .catch((error) => {
        reportRequestFailure(error, "auth_handler_failed");
        return { passing: false, messages: [] as string[] };
      });
    if (!surface.passing) {
      await revokeNewSession(env, sessionToken).catch(() => undefined);
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Authentication could not be completed" }, { status: 403 });
    }
  }

  if (enforcing && (!userId || !sessionToken)) {
    if (sessionToken) await revokeNewSession(env, sessionToken);
    await finalizeAudit(env, auditId, userId, null, "failure");
    return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
  }

  let evaluatedRisk: FingerprintRisk | null = null;
  let deviceCheckId: string | null = null;
  if (((verifiedEvent && eventClaimed) || openDigest) && userId) {
    try {
      const isPrivilegedUser = await loadUserHasPrivilegedMfaRole(env, userId);
      const risk = verifiedEvent && eventClaimed
        ? await evaluateFingerprintRisk({ env, userId, event: verifiedEvent, request, isPrivilegedUser })
        : await evaluateFallbackRisk({ env, userId, openDigest: openDigest!, request, isPrivilegedUser });
      evaluatedRisk = risk;
      onDevice?.({ visitorDigest: risk.visitorDigest, told: false });
      const effectiveAction = risk.action;
      let decisionRecorded = true;
      decisionRecorded = await writeRiskDecision(
        env,
        userId,
        verifiedEvent?.eventId ?? null,
        effectiveAction,
        risk.reasons,
        path,
      );

      if (enforcing && !decisionRecorded) {
        if (sessionToken) await revokeNewSession(env, sessionToken);
        await finalizeAudit(env, auditId, userId, null, "failure");
        return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
      }

      if (enforcing && effectiveAction === "deny") {
        if (sessionToken) await revokeNewSession(env, sessionToken);
        await alertRiskyLogin(env, { userId, from: request, reasons: risk.reasons, outcome: "blocked", visitorDigest: risk.visitorDigest, proof: path === PASSKEY_LOGIN_PATH ? "passkey" : "password" });
        await finalizeAudit(env, auditId, userId, null, "failure");
        return Response.json({ error: "Authentication could not be completed" }, { status: 403 });
      }
      if (enforcing && effectiveAction === "step_up" && sessionToken) {
        // The session is issued, but SSO issuance stays withheld until the
        // user completes a second factor (gate lives at the authorize path).
        const privilegedPasskey = path === PASSKEY_LOGIN_PATH && isPrivilegedUser;
        const own = privilegedPasskey
          ? await sessionChallengeMethods(env, userId!, sessionToken, ["mfa_required"])
          : await usableSecondFactors(env, userId!);
        const policyReasons = privilegedPasskey && heldSecondFactors(own).length > 0 ? ["mfa_required", ...risk.reasons] : undefined;
        // No factor of its own and nothing beyond a new device: sign-in continues.
        const methods = own.length > 0 ? own : isNewDeviceOnly(risk.reasons) ? null : await riskSecondFactors(env, userId!);
        if (methods?.length === 0) {
          await revokeNewSession(env, sessionToken);
          await alertRiskyLogin(env, { userId, from: request, reasons: risk.reasons, outcome: "blocked", riskDetected: true,
            visitorDigest: risk.visitorDigest, proof: path === PASSKEY_LOGIN_PATH ? "passkey" : "password" });
          await finalizeAudit(env, auditId, userId, null, "failure");
          return Response.json({ error: "Additional verification is required before signing in" }, { status: 403 });
        }
        if (methods) {
          const opened = await openStepUpChallenge({
            env,
            sessionToken,
            userId: userId!,
            reasons: policyReasons ?? risk.reasons,
            requestPath: path,
          }).catch(() => false);
          if (!opened) {
            await revokeNewSession(env, sessionToken);
            await finalizeAudit(env, auditId, userId, null, "failure");
            return Response.json({ error: "Step-up verification is unavailable" }, { status: 503 });
          }
          const challenge = await getStepUpChallenge(env, sessionToken);
          pendingStepUpAnnotation = { methods, expiresAt: challenge.expiresAt, reasons: policyReasons };
        }
      }
      if (verifiedEvent) {
        await recordFingerprintObservation({ env, userId, event: verifiedEvent, risk });
        await bindFingerprintEventUser(env, verifiedEvent.eventId, userId);
      }
      deviceCheckId = await recordDeviceCheck(env, { userId, action: path === PASSKEY_LOGIN_PATH ? "login.passkey" : "login.password",
        request, risk, event: verifiedEvent, openDigest, sessionToken });
    } catch (error) {
      signalError = "risk_evaluation_unavailable";
      if (enforcing) {
        reportRequestFailure(error, "device_risk_unavailable");
        if (sessionToken) await revokeNewSession(env, sessionToken);
        await finalizeAudit(env, auditId, userId, null, "failure");
        return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
      }
    }
  } else if (mode !== "disabled") {
    if ((verifiedEvent || openDigest) && enforcing) {
      if (sessionToken) await revokeNewSession(env, sessionToken);
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
    }
    const decisionRecorded = await writeRiskDecision(
      env,
      userId,
      eventId,
      "observe",
      [signalError ?? "event_not_bound_to_user"],
      path,
    );
    if (enforcing && !decisionRecorded) {
      if (sessionToken) await revokeNewSession(env, sessionToken);
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Device risk verification is unavailable" }, { status: 503 });
    }
  }

  if (path === PASSKEY_LOGIN_PATH && userId && sessionToken) {
    try {
      if (!await recordSessionMfaProof(env, sessionToken, userId, "passkey")) throw new Error("Passkey proof unavailable");
      if (!pendingStepUpAnnotation) {
        const user = await env.DB.prepare('SELECT id, role FROM "user" WHERE id = ?').bind(userId).first<{ id: string; role: string | null }>();
        if (!user) throw new Error("User unavailable");
        if (hasPrivilegedMfaRole(user.role)) {
          const challenge = await owedChallenge(env, { user }, sessionToken, request, true);
          if (challenge.state === "pending") {
            const { expiresAt, reasons } = challenge;
            const methods = await sessionChallengeMethods(env, userId, sessionToken, reasons);
            pendingStepUpAnnotation = { methods, expiresAt, reasons };
          }
        }
      }
    } catch (error) {
      reportRequestFailure(error, "mfa_state_unavailable");
      await revokeNewSession(env, sessionToken).catch(() => undefined);
      await finalizeAudit(env, auditId, userId, null, "failure");
      return Response.json({ error: "Step-up verification is unavailable" }, { status: 503 });
    }
  }
  if (userId && sessionToken) noteAuditSession({ id: userId }, { token: sessionToken }, true);
  const auditFinalized = await finalizeAudit(env, auditId, userId, null, "success", { rememberMe });
  if (!auditFinalized) {
    if (sessionToken) await revokeNewSession(env, sessionToken);
    return Response.json({ error: "Authentication audit could not be finalized" }, { status: 503 });
  }
  if (path === PASSKEY_LOGIN_PATH && userId) {
    await recordReputationOutcome(env, policyClientIp(request), userId, true).catch(() => undefined);
  }
  // The session stays, but it might still owe a second factor.
  if (userId && sessionToken && evaluatedRisk) {
    const told = await alertRiskyLogin(env, { userId, from: request, reasons: evaluatedRisk.reasons,
      outcome: pendingStepUpAnnotation ? "waiting" : "signed_in", riskDetected: evaluatedRisk.action === "step_up" || evaluatedRisk.action === "deny",
      visitorDigest: evaluatedRisk.visitorDigest, proof: path === PASSKEY_LOGIN_PATH ? "passkey" : "password" });
    onDevice?.({ visitorDigest: evaluatedRisk.visitorDigest, told, deviceCheckId, owesFactor: pendingStepUpAnnotation !== null });
  }
  if (sessionToken && userId && (!signalError || signalError === "missing_event") &&
      (evaluatedRisk?.trustedDeviceId || await requestBrowserId(env, request))) {
    const issued = await (await auth.$context).internalAdapter.findSession(sessionToken);
    if (issued && await applyLoginTrust(env, request, issued.session, evaluatedRisk ?? { reasons: [] }, undefined, !!pendingStepUpAnnotation)) {
      authResponse = await persistLoginResponse(env, auth, request, authResponse, sessionToken);
    }
  }
  if (sessionToken && userId && (!pendingStepUpAnnotation || pendingStepUpAnnotation.reasons?.includes("mfa_required"))) {
    const visitorDigest = evaluatedRisk?.visitorDigest;
    await bindSessionNetwork({ env, sessionToken, userId, request, ...(visitorDigest ? { visitorDigest } : {}) }).catch(() => false);
  }
  if (pendingStepUpAnnotation) {
    return annotateStepUpChallenge(env, userId!, sessionToken, authResponse, pendingStepUpAnnotation);
  }
  if (sessionToken && userId) {
    const exemption = await loginRequiresSecondFactor(env, userId).catch(() => false) && await evaluateAdaptiveMfaExemption(env, { userId, request,
      trustedDeviceId: evaluatedRisk?.trustedDeviceId, riskAction: evaluatedRisk?.action,
      riskReasons: signalError ? [...(evaluatedRisk?.reasons ?? []), signalError] : evaluatedRisk?.reasons,
      networkTier: evaluatedRisk?.networkTier });
    if (exemption && exemption.exempt) await recordAdaptiveMfaExemption(env, sessionToken, userId, exemption);
  }
  return authResponse;
}

async function revokeNewSession(env: Env, token: string): Promise<void> {
  await env.DB.prepare('DELETE FROM "session" WHERE token = ?').bind(token).run();
}

async function bindFingerprintEventUser(env: Env, eventId: string, userId: string): Promise<void> {
  await env.DB.prepare(
    `UPDATE fingerprint_event_claims SET user_id = ?
     WHERE event_id = ? AND user_id IS NULL AND consumed_at IS NOT NULL`,
  )
    .bind(userId, eventId)
    .run();
}

export async function findNewSessionFromResponse(
  env: Env,
  response: Response,
): Promise<{ token: string; userId: string } | null> {
  let cookies: string[] = [];
  if (typeof response.headers.getSetCookie === "function") {
    cookies = response.headers.getSetCookie();
  } else {
    const header = response.headers.get("set-cookie");
    if (header) cookies = header.split(/,(?=\s*(?:__Secure-|__Host-|better-auth\.)?[^;,]+=)/g);
  }

  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator < 0) continue;
    const name = cookie.slice(0, separator).trim();
    if (!name.endsWith("session_token")) continue;
    const rawValue = cookie.slice(separator + 1).split(";", 1)[0]?.trim();
    if (!rawValue) continue;
    let decodedValue: string;
    try {
      decodedValue = decodeURIComponent(rawValue);
    } catch {
      continue;
    }
    const token = decodedValue.split(".", 1)[0];
    if (!token) continue;
    const session = await env.DB.prepare(
      'SELECT token, "userId" FROM "session" WHERE token = ? LIMIT 1',
    )
      .bind(token)
      .first<{ token: string; userId: string }>();
    if (session) return session;
  }
  return null;
}

async function finalizeAudit(
  env: Env,
  auditId: string,
  actorUserId: string | null,
  targetUserId: string | null,
  outcome: "success" | "failure",
  eventContext?: Record<string, unknown>,
): Promise<boolean> {
  try {
    await updateAuditEvent(env, auditId, {
      actor_user_id: actorUserId,
      target_user_id: targetUserId,
      outcome,
      event_context: eventContext,
    });
    return true;
  } catch {
    // The started record is retained for reconciliation; the caller still withholds risk-denied sessions.
    return false;
  }
}

export async function writeRiskDecision(
  env: Env,
  userId: string | null,
  _providerEventId: string | null,
  action: "allow" | "step_up" | "deny" | "observe",
  reasons: string[],
  requestPath: string,
  subject: string | null = null,
): Promise<boolean> {  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const safeReasons = JSON.stringify(reasons.slice(0, 12));
  try {
    await env.DB.prepare(
      `INSERT INTO fingerprint_risk_decisions
        (id, user_id, event_id, action, reasons, request_path, occurred_at, subject)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(id, userId, null, action, safeReasons, requestPath, now, subject)
      .run();
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: userId,
      target_user_id: userId,
      event_type: `authentication.fingerprint.risk_${action}`,
      outcome: action === "deny" ? "failure" : "success",
      request_path: requestPath,
    });
    await env.DB.prepare(
      "DELETE FROM fingerprint_risk_decisions WHERE occurred_at < ?",
    )
      .bind(new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString())
      .run();
    return true;
  } catch {
    return false;
  }
}
