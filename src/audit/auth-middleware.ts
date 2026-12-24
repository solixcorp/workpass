import type { Env } from "../env";
import { createAuth, type AuthInstance } from "../auth/config";
import { auditStandaloneOperation, insertAuditEvent, updateAuditEvent } from "./store";
import { reportRequestFailure } from "./request-context";
import {
  handleFingerprintRiskLogin,
  isInteractiveAuthorization,
  isFingerprintRiskLogin,
} from "../security/risk-auth-middleware";
import { revokeTrustedDevices } from "../security/trusted-device-store";
import { enforceOidcPolicy, enforcePlaceAndDevice } from "../access/oidc-gate";
import { recordOAuthGrant } from "../security/app-grants";
import { recordLogin } from "../users/login-history";
import { notifySecurity } from "../users/notifications";
import { mfaEnrolledNotice, mfaRemovedNotice } from "../users/security-notices";
import { mayEnrollFactor, recordSessionMfaProof } from "../mfa/second-factor";
import { findNewSessionFromResponse } from "../security/risk-auth-middleware";
import { confirmOtpDestination, OTP_CHANNEL_HEADER } from "../mfa/otp-destination";
import { enforceMfaPolicy } from "../mfa/policy";
import { appSessionSnapshot, logoutUserFromApps } from "../oauth/app-logout";
import { revokeOAuth1UserTokens } from "../oauth1/store";
import { enforceSessionGeoBinding } from "../security/session-geo-binding";
import { administratorMfaAllowed } from "../security/authorization";
import { sessionChallengeBlocks, transferVerifiedStepUpChallenge } from "../security/step-up";
import { consumeBudget, requestClientIp } from "../security/rate-budget";
import { answersRiskByCode, sendRiskCode, verifyRiskCode } from "../security/risk-code";
import { beginCodeCheck, codeLock, mfaBucket } from "../security/code-attempts";
import { sentByAnotherSite } from "../security/request-origin";
import { PASSKEY_LOGIN_PATH, rememberLogin } from "../auth/login-session";

const auditEventTypes: Record<string, string> = {
  "POST /api/auth/sign-up/email": "identity.user.public_registration.denied",
  "POST /api/auth/sign-in/email": "authentication.password.success_or_failure",
  "POST /api/auth/sign-in/username": "authentication.username.success_or_failure",
  "POST /api/auth/change-password": "identity.user.password_change.success_or_failure",
  "POST /api/auth/sign-out": "authentication.session.sign_out",
  "POST /api/auth/passkey/verify-authentication": "authentication.passkey.success_or_failure",
  "POST /api/auth/passkey/verify-registration": "authentication.passkey.registration.success_or_failure",
  "GET /api/auth/oauth2/authorize": "oauth.authorization.request",
  "POST /api/auth/oauth2/authorize": "oauth.authorization.request",
  "POST /api/auth/oauth2/token": "oauth.token.issue_or_refresh",
  "POST /api/auth/oauth2/revoke": "oauth.token.revoke",
  "POST /api/auth/oauth2/introspect": "oauth.token.introspect",
  "POST /api/auth/oauth2/consent": "oauth.user_consent",
  "POST /api/auth/admin/create-user": "identity.user.create.success_or_failure",
  "POST /api/auth/admin/update-user": "identity.user.update.success_or_failure",
  "POST /api/auth/admin/set-user-password": "identity.user.password_reset.success_or_failure",
  "POST /api/auth/admin/set-role": "identity.user.role_change.success_or_failure",
  "POST /api/auth/admin/ban-user": "identity.user.disable.success_or_failure",
  "POST /api/auth/admin/unban-user": "identity.user.enable.success_or_failure",
  "POST /api/auth/admin/remove-user": "identity.user.remove.success_or_failure",
  "POST /api/auth/admin/revoke-user-sessions": "identity.user.sessions_revoke.success_or_failure",
  "POST /api/auth/revoke-sessions": "identity.user.sessions_revoke.success_or_failure",
  "POST /api/auth/admin/revoke-user-session": "identity.user.session_revoke.success_or_failure",
  "POST /api/auth/oauth2/register": "oauth.client.register.success_or_failure",
  "POST /api/auth/admin/impersonate-user": "identity.user.impersonate.success_or_failure",
  "POST /api/auth/admin/stop-impersonating": "identity.user.impersonate_stop.success_or_failure",
  "POST /api/auth/two-factor/disable": "mfa.two_factor.disable",
};

/**
 * What a session still owing a second factor may call on the Better Auth
 * surface: the endpoints that answer the challenge (or sign in afresh with a
 * passkey) and nothing that reads, adds or removes factor material.
 */
const challengeAnswerPaths = new Set([
  "/api/auth/two-factor/verify-totp",
  "/api/auth/two-factor/verify-otp",
  "/api/auth/two-factor/send-otp",
  "/api/auth/two-factor/verify-backup-code",
  "/api/auth/passkey/generate-authenticate-options",
  "/api/auth/passkey/verify-authentication",
  "/api/auth/passkey/authenticate",
]);

/** Account changes that a password-only session must not make while its challenge is open. */
const challengeBlockedAccountPaths = new Set([
  "/api/auth/update-user",
  "/api/auth/change-email",
  "/api/auth/change-password",
  "/api/auth/set-password",
  "/api/auth/delete-user",
  "/api/auth/revoke-session",
  "/api/auth/revoke-sessions",
  "/api/auth/revoke-other-sessions",
  "/api/auth/link-social",
  "/api/auth/unlink-account",
]);

const SEND_OTP_PER_HOUR = 10;
const SIGN_UP_AUDIT_PER_HOUR = 20;
const HOUR_MS = 60 * 60 * 1000;

const impersonationNotice = {
  kind: "security_account",
  title: "관리자가 내 계정으로 로그인했어요",
  body: "관리자가 지원을 위해 내 계정으로 대신 로그인했어요. 모르는 일이라면 관리자에게 알려 주세요.",
  link: "/security",
};

function impersonatorOf(session: { session?: unknown } | null | undefined): string | null {
  const value = (session?.session as { impersonatedBy?: unknown } | undefined)?.impersonatedBy;
  return typeof value === "string" && value.length > 0 && value.length <= 128 ? value : null;
}

/**
 * The Better Auth endpoints whose success IS a passed second factor. A
 * successful verification returns { token, user } in both the sign-in
 * continuation case (new session issued) and the already-signed-in case
 * (existing session echoed), so the proof binds to the verified session.
 */
const twoFactorVerifyPaths = new Set([
  "/api/auth/two-factor/verify-totp",
  "/api/auth/two-factor/verify-otp",
  "/api/auth/two-factor/verify-backup-code",
]);

function getResponseUserId(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const user = (value as { user?: unknown }).user;
  if (!user || typeof user !== "object") return null;
  const id = (user as { id?: unknown }).id;
  return typeof id === "string" ? id : null;
}

// Better Auth can wrap a database trigger abort in its own generic error
// response. Recheck the invariant after a failed mutation so a racing caller
// receives the same conflict as the pre-check, without masking a success.
async function lastAdminConflict(env: Env, path: string, targetUserId: string | null, body: { role?: unknown } | null): Promise<Response | null> {
  if (!targetUserId || !["/api/auth/admin/ban-user", "/api/auth/admin/set-role"].includes(path)) return null;
  if (path.endsWith("set-role")) {
    const roles = typeof body?.role === "string" ? body.role.split(",") : Array.isArray(body?.role) ? body.role : [];
    if (roles.some((role) => typeof role === "string" && role.trim() === "admin")) return null;
  }
  const target = await env.DB.prepare('SELECT role, banned FROM "user" WHERE id = ?').bind(targetUserId)
    .first<{ role: string | null; banned: number | null }>();
  if (!target || target.banned || !target.role?.split(",").some((role) => role.trim() === "admin")) return null;
  const others = await env.DB.prepare('SELECT role FROM "user" WHERE id != ? AND COALESCE(banned, 0) = 0')
    .bind(targetUserId).all<{ role: string | null }>();
  if (others.results.some((row) => row.role?.split(",").some((role) => role.trim() === "admin"))) return null;
  return Response.json({ error: path.endsWith("ban-user") ? "마지막 관리자는 차단할 수 없습니다." : "마지막 관리자는 권한을 변경할 수 없습니다." }, { status: 409 });
}

export async function auditAuthRequest(request: Request, env: Env): Promise<Response> {
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  const login = request.method === "POST" && isFingerprintRiskLogin(path);
  const body = login ? await request.clone().json().catch(() => null) as { rememberMe?: unknown } | null : null;
  const rememberMe = rememberLogin(env, body?.rememberMe);
  const auth = createAuth(env, path === `/api/auth${PASSKEY_LOGIN_PATH}` && rememberMe);
  const eventType = auditEventTypes[`${request.method} ${path}`];

  // The phone-number plugin signs the caller in once a texted code matches.
  // That would be a second way in that skips the password and the second
  // factor, so none of its routes are served; verifying a number is done by
  // /api/me/phone/* for a signed-in person only.
  if (path.startsWith("/api/auth/phone-number/") || path === "/api/auth/sign-in/phone-number") {
    return Response.json({ error: "Not found" }, { status: 404 });
  }

  const bindingRejection = await enforceSessionGeoBinding({ request, env, auth });
  if (bindingRejection) return bindingRejection;

  const impersonationPath = path === "/api/auth/admin/impersonate-user" || path === "/api/auth/admin/stop-impersonating";
  if (impersonationPath && request.method === "POST" && request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
    return Response.json({ error: "잘못된 요청 출처입니다." }, { status: 403 });
  }

  if (path.startsWith("/api/auth/admin/")) {
    const actor = await auth.api.getSession({ headers: request.headers }).catch(() => null);
    if (!actor) return Response.json({ error: "Unauthorized" }, { status: 401 });
    // Leaving an impersonated session only gives the administrator's own
    // session back; it runs as the impersonated user, whose proofs it lacks.
    const leaving = path === "/api/auth/admin/stop-impersonating" && impersonatorOf(actor) !== null;
    if (!leaving && !await administratorMfaAllowed(env, actor)) {
      return Response.json({ error: "Additional verification is required" }, { status: 403 });
    }
  }

  const policyRejection = await enforceOidcPolicy(request, env, auth);
  if (policyRejection) return policyRejection;

  if (request.method === "POST" && challengeBlockedAccountPaths.has(path)) {
    const actor = await auth.api.getSession({ headers: request.headers }).catch(() => null);
    if (actor && await sessionChallengeBlocks(env, actor.session.token)) {
      return Response.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, { status: 403 });
    }
  }

  if ((request.method === "POST" && (path.startsWith("/api/auth/two-factor/") || path.startsWith("/api/auth/passkey/"))) ||
      (request.method === "GET" && path === "/api/auth/passkey/generate-register-options")) {
    const actor = await auth.api.getSession({ headers: request.headers });
    // A password-only session holding an open challenge may answer it and do
    // nothing else here: reading the authenticator key, minting backup codes
    // or turning the factor off would each let it skip the challenge.
    if (actor && !challengeAnswerPaths.has(path) && await sessionChallengeBlocks(env, actor.session.token)) {
      return Response.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, { status: 403 });
    }
    const mfaRejection = await enforceMfaPolicy(request, env, actor);
    if (mfaRejection) return mfaRejection;
    // An account without a second factor answers a risky sign-in with a code. Better Auth would turn
    // that code into an enrolled factor, so it is sent and checked here.
    const codePath = path === "/api/auth/two-factor/send-otp" || path === "/api/auth/two-factor/verify-otp";
    const checking = twoFactorVerifyPaths.has(path);
    if ((checking || codePath) && sentByAnotherSite(env, request.headers)) return Response.json({ error: "Invalid origin" }, { status: 403 });
    // Like Better Auth, prefer the live session when both cookies are present.
    const pending = !actor && (checking || codePath) ? await auth.api.pendingFactorOwner({ headers: request.headers }) : null;
    const factorUserId = actor?.user.id ?? pending?.userId;
    if ((checking || codePath) && !factorUserId) return Response.json({ error: "Unauthorized" }, { status: 401 });
    let riskOwner: { token: string; userId: string } | null = null;
    if (actor && codePath) {
      const owner = { token: actor.session.token, userId: actor.user.id };
      try {
        if (await answersRiskByCode(env, owner)) riskOwner = owner;
      } catch (error) {
        reportRequestFailure(error, "mfa_state_unavailable");
        return Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 });
      }
      if (riskOwner && request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
        return Response.json({ error: "잘못된 요청 출처입니다." }, { status: 403 });
      }
      if (riskOwner && path === "/api/auth/two-factor/verify-otp") {
        return verifyRiskCode(env, riskOwner, await request.clone().json().catch(() => null));
      }
    }
    if (request.method === "POST" && path === "/api/auth/two-factor/send-otp") {
      const locked = await codeLock(env, mfaBucket(factorUserId!));
      if (locked) return locked;
      const headers = new Headers(request.headers);
      headers.delete(OTP_CHANNEL_HEADER);
      if (actor) {
        // Nothing is sent before the person has named where it goes.
        const channel = await confirmOtpDestination(env, actor.user.id, await request.clone().json().catch(() => null), actor.session.token);
        if (channel instanceof Response) return channel;
        headers.set(OTP_CHANNEL_HEADER, channel);
      }
      request = new Request(request, { headers });
      // Every code is a text or a mail someone pays for and a guess window;
      // without a session the sign-in continuation is keyed by address.
      const key = actor ? `two_factor_send:user:${actor.user.id}` : `two_factor_send:ip:${requestClientIp(request)}`;
      const budget = await consumeBudget(env, key, SEND_OTP_PER_HOUR, HOUR_MS);
      if (!budget) return Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 });
      if (!budget.allowed) {
        return Response.json({ error: "코드를 너무 많이 요청했어요. 잠시 후 다시 시도하세요." }, { status: 429, headers: { "Retry-After": String(budget.retryAfter) } });
      }
      const channel = headers.get(OTP_CHANNEL_HEADER);
      if (riskOwner && (channel === "sms" || channel === "email")) return sendRiskCode(env, riskOwner, channel);
    }
    if (actor) {
      try {
        let enrollment = path === "/api/auth/passkey/generate-register-options" || path === "/api/auth/passkey/verify-registration";
        if (path === "/api/auth/two-factor/verify-totp") {
          const factor = await env.DB.prepare('SELECT verified FROM "twoFactor" WHERE "userId" = ? LIMIT 1')
            .bind(actor.user.id).first<{ verified: number | boolean | null }>();
          enrollment = !!factor && factor.verified !== 1 && factor.verified !== true;
        } else if (path === "/api/auth/two-factor/verify-otp") {
          const user = await env.DB.prepare('SELECT "twoFactorEnabled" AS enabled FROM "user" WHERE id = ?')
            .bind(actor.user.id).first<{ enabled: number | boolean | null }>();
          if (!user) throw new Error("Missing user");
          enrollment = !user.enabled;
        }
        if (enrollment && !await mayEnrollFactor(env, actor)) {
          return Response.json({ error: "Additional verification is required before adding a factor." }, { status: 403 });
        }
      } catch (error) {
        reportRequestFailure(error, "mfa_state_unavailable");
        return Response.json({ error: "Factor enrollment could not be checked" }, { status: 503 });
      }
    }
    if (checking && factorUserId) return auditTwoFactorVerification(request, env, auth, factorUserId, actor, pending?.key);
  }

  if (request.method === "POST" && path === "/api/auth/sign-up/email") {
    return denyPublicRegistration(request, env, auth, eventType!);
  }

  if (login) {
    let visitorDigest: string | null = null;
    const response = await handleFingerprintRiskLogin(
      request,
      env,
      auth,
      eventType ?? "authentication.login.success_or_failure",
      (digest) => { visitorDigest = digest; },
      rememberMe,
    );
    if (response.ok) {
      try {
        const newSession = await findNewSessionFromResponse(env, response);
        if (newSession) {
          if (path === "/api/auth/passkey/verify-authentication") await recordSessionMfaProof(env, newSession.token, newSession.userId, "passkey").catch(() => false);
          await recordLogin(env, request, newSession.userId, path === "/api/auth/passkey/verify-authentication" ? "passkey" : "password", newSession.token, visitorDigest);
        }
      } catch {
        // History is best-effort; without a durable proof, method-specific gates fail closed.
      }
    }
    return response;
  }

  if (isInteractiveAuthorization(path)) {
    const refused = await enforcePlaceAndDevice(request, env, auth);
    if (refused) return refused;
  }

  if (path === "/api/auth/oauth2/register" && eventType) {
    return auditClientRegistration(request, env, auth, eventType);
  }

  // A copy taken before the provider reads the body, for the grant record.
  const grantCopy = path.startsWith("/api/auth/oauth2/") ? request.clone() : null;

  if (!eventType) {
    const removal = request.method === "POST" && path === "/api/auth/passkey/delete-passkey";
    const removalSession = removal ? await auth.api.getSession({ headers: request.headers }).catch(() => null) : null;
    const answer = await auth.handler(request);
    if (answer.ok && removalSession) await notifySecurity(env, removalSession.user.id, mfaRemovedNotice);
    if (grantCopy && path === "/api/auth/oauth2/continue") {
      const continuing = await auth.api.getSession({ headers: request.headers }).catch(() => null);
      await recordOAuthGrant(env, grantCopy, answer, continuing?.user.id ?? null);
    }
    return answer;
  }

  let targetUserId: string | null = null;
  let adminBody: { userId?: unknown; role?: unknown } | null = null;
  if (request.method === "POST" && path.startsWith("/api/auth/admin/")) {
    try {
      adminBody = (await request.clone().json()) as { userId?: unknown; role?: unknown } | null;
      targetUserId = typeof adminBody?.userId === "string" ? adminBody.userId : null;
    } catch {
      // Bodies can contain credentials; only retain the target identifier.
    }
  }

  let actorUserId: string | null = null;
  // An administrator acting through an impersonated session is the real actor;
  // every event it causes names them, not only the impersonation itself.
  let impersonatedBy: string | null = null;
  try {
    const session = await auth.api.getSession({ headers: request.headers });
    actorUserId = session?.user.id ?? null;
    impersonatedBy = impersonatorOf(session);
  } catch {
    // Continue so the auth endpoint returns its normal authentication error.
  }
  if (path === "/api/auth/admin/stop-impersonating" && impersonatedBy) {
    targetUserId = actorUserId;
    actorUserId = impersonatedBy;
  }

  // These checks must run before Better Auth mutates anything. In particular,
  // never perform offboarding work merely because a caller supplied a userId:
  // authenticate and authorize the caller first.
  if (request.method === "POST" && ["/api/auth/admin/remove-user", "/api/auth/admin/ban-user", "/api/auth/admin/set-role"].includes(path)) {
    if (request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
      return Response.json({ error: "잘못된 요청 출처입니다." }, { status: 403 });
    }
    const actor = await auth.api.getSession({ headers: request.headers }).catch(() => null);
    const actorRole = (actor?.user as { role?: unknown } | undefined)?.role;
    if (!actor) return Response.json({ error: "인증이 필요합니다." }, { status: 401 });
    if (typeof actorRole !== "string" || !actorRole.split(",").map((role) => role.trim()).includes("admin")) {
      return Response.json({ error: "관리자 권한이 필요합니다." }, { status: 403 });
    }
    if (targetUserId && path === "/api/auth/admin/remove-user" && targetUserId === actor.user.id) {
      return Response.json({ error: "자기 자신을 삭제할 수 없습니다." }, { status: 409 });
    }
    const role = adminBody?.role;
    const newRoles = typeof role === "string" ? role.split(",") : Array.isArray(role) ? role : null;
    const removesAdmin = path !== "/api/auth/admin/set-role" || (newRoles !== null && !newRoles.some((r) => typeof r === "string" && r.trim() === "admin"));
    if (targetUserId && removesAdmin) {
      const target = await env.DB.prepare('SELECT role, banned FROM "user" WHERE id = ?').bind(targetUserId)
        .first<{ role: string | null; banned: number | null }>();
      if (target && !target.banned && target.role?.split(",").map((r) => r.trim()).includes("admin")) {
        const admins = await env.DB.prepare(`SELECT role FROM "user" WHERE COALESCE(banned, 0) = 0`).all<{ role: string | null }>();
        if (admins.results.filter((row) => row.role?.split(",").map((r) => r.trim()).includes("admin")).length <= 1) {
          const action = path.endsWith("remove-user") ? "삭제" : path.endsWith("ban-user") ? "차단" : "권한을 변경";
          return Response.json({ error: `마지막 관리자는 ${action}할 수 없습니다.` }, { status: 409 });
        }
      }
    }
    // SCIM deactivation presently requires a live user and mapping, and the
    // Better Auth delete runs outside any D1 cleanup transaction. Until that
    // lifecycle can be made atomic, refuse deletion instead of orphaning
    // credentials or silently leaving remote accounts active.
    if (path === "/api/auth/admin/remove-user") {
      return Response.json({ error: "사용자 삭제를 일시적으로 사용할 수 없습니다." }, { status: 503 });
    }
  }

  const revokeUserId = path === "/api/auth/revoke-sessions" ? actorUserId : path === "/api/auth/admin/revoke-user-sessions" ? targetUserId : null;
  const revokeSession = path === "/api/auth/revoke-sessions" ? await auth.api.getSession({ headers: request.headers }).catch(() => null) : null;
  const beforeSessions = revokeUserId ? await env.DB.prepare('SELECT id FROM "session" WHERE "userId" = ?')
    .bind(revokeUserId).all<{ id: string }>().catch(() => null) : null;

  const eventId = crypto.randomUUID();
  try {
    await insertAuditEvent(env, {
      id: eventId,
      actor_user_id: actorUserId,
      target_user_id: targetUserId,
      event_type: eventType,
      outcome: "started",
      request_path: path,
    });
  } catch (error) {
    reportRequestFailure(error, "audit_write_failed");
    return Response.json({ error: "Audit event could not be recorded" }, { status: 503 });
  }

  let response: Response;
  // The ban trigger and session FK actions can erase the active-token/sid
  // evidence. Capture it before the mutation; only dispatch after success.
  const appLogout = request.method === "POST" && targetUserId &&
    (path === "/api/auth/admin/ban-user" || path === "/api/auth/admin/revoke-user-sessions")
    ? await appSessionSnapshot(env, targetUserId).catch(() => undefined) : undefined;
  const selfLogout = revokeSession ? await appSessionSnapshot(env, revokeSession.user.id).catch(() => undefined) : undefined;
  try {
    response = await auth.handler(request);
  } catch (error) {
    reportRequestFailure(error, "auth_handler_failed");
    try {
      await updateAuditEvent(env, eventId, {
        actor_user_id: actorUserId,
        target_user_id: targetUserId,
        outcome: "failure",
      });
    } catch {
      // Keep the started event for operational reconciliation.
    }
    return await lastAdminConflict(env, path, targetUserId, adminBody).catch(() => null)
      ?? Response.json({ error: "Authentication operation failed" }, { status: 500 });
  }
  if (response.status >= 500) {
    response = await lastAdminConflict(env, path, targetUserId, adminBody).catch(() => null) ?? response;
  }
  if (response.ok && targetUserId && (path === "/api/auth/admin/ban-user" || path === "/api/auth/admin/revoke-user-sessions")) {
    await logoutUserFromApps(env, targetUserId, { reason: path, snapshot: appLogout });
  }
  if (response.ok && targetUserId && path === "/api/auth/admin/ban-user") {
    try {
      await revokeOAuth1UserTokens(env, targetUserId);
    } catch {
      return Response.json({ error: "OAuth 1 토큰을 폐기하지 못했습니다.", eventId }, { status: 503 });
    }
  }
  if (response.ok && revokeSession) await logoutUserFromApps(env, revokeSession.user.id, { reason: "self_all_sessions", snapshot: selfLogout });
  let sessionCount: number | undefined;
  if (response.ok && beforeSessions && revokeUserId) {
    const afterSessions = await env.DB.prepare('SELECT id FROM "session" WHERE "userId" = ?')
      .bind(revokeUserId).all<{ id: string }>().catch(() => null);
    if (afterSessions) {
      const remaining = new Set(afterSessions.results.map((row) => row.id));
      sessionCount = beforeSessions.results.filter((row) => !remaining.has(row.id)).length;
    }
  }
  if (grantCopy) await recordOAuthGrant(env, grantCopy, response, actorUserId);
  if (
    response.ok &&
    (path === "/api/auth/admin/ban-user" ||
      path === "/api/auth/admin/set-user-password" ||
      path === "/api/auth/admin/remove-user" ||
      path === "/api/auth/change-password") &&
    (targetUserId || actorUserId)
  ) {
    try {
      await revokeTrustedDevices(env, targetUserId ?? actorUserId!);
    } catch {
      // The primary mutation already succeeded. Leave the audit event started
      // for operator reconciliation rather than reporting a fully completed operation.
      return Response.json({ error: "Trusted-device revocation failed", eventId }, { status: 503 });
    }
  }
  if (response.ok && path === "/api/auth/admin/impersonate-user" && targetUserId) {
    await notifySecurity(env, targetUserId, impersonationNotice);
  }
  if (response.ok && path === "/api/auth/two-factor/disable" && actorUserId) {
    await notifySecurity(env, actorUserId, mfaRemovedNotice);
  }
  if (response.ok && path !== "/api/auth/admin/stop-impersonating") {
    try {
      const responseUserId = getResponseUserId(await response.clone().json());
      targetUserId = responseUserId ?? targetUserId;
      if (
        (path.startsWith("/api/auth/sign-in/") ||
          path === "/api/auth/passkey/verify-authentication") &&
        responseUserId
      ) {
        actorUserId = responseUserId;
        targetUserId = null;
      }
    } catch {
      // Some successful endpoints have no JSON body.
    }
  }

  try {
    await updateAuditEvent(env, eventId, {
      actor_user_id: actorUserId,
      target_user_id: targetUserId,
      outcome: response.ok || (response.status >= 300 && response.status < 400)
        ? "success"
        : "failure",
      event_context: sessionCount === undefined && !impersonatedBy ? undefined : {
        ...(sessionCount === undefined ? {} : { sessionCount }),
        ...(impersonatedBy ? { impersonatedBy } : {}),
      },
    });
  } catch (error) {
    reportRequestFailure(error, "audit_finalize_failed");
    return Response.json({ error: "Operation audit finalization failed", eventId }, { status: 503 });
  }

  return response;
}

/**
 * A successful two-factor verification records a session-bound MFA proof.
 * Fail closed: an unverifiable verification must not be reported as success,
 * because requireMfa policies honor only durable proofs.
 *
 * Prefer a session issued or rotated by this verification over the echoed
 * body token: the plugin rotates the session on the FIRST verification
 * (new cookie issued, old session row deleted) while the body still carries
 * the rotated-out token. Only tokens that resolve in the session table are
 * recorded.
 */
export async function handleTwoFactorVerification(request: Request, env: Env, auth: AuthInstance): Promise<Response> {
  return (await performTwoFactorVerification(request, env, auth)).response;
}

async function auditTwoFactorVerification(request: Request, env: Env, auth: AuthInstance, userId: string, prior: Awaited<ReturnType<AuthInstance["api"]["getSession"]>>, pendingKey?: string) {
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  const factor = path.endsWith("verify-totp") ? "totp" : path.endsWith("verify-backup-code") ? "backup_code" : "otp";
  const impersonatedBy = impersonatorOf(prior);
  return auditStandaloneOperation(env, `mfa.${factor}.verify`, path, async () => {
    const check = await beginCodeCheck(env, mfaBucket(userId));
    if (check instanceof Response) return { response: check, actorUserId: userId, eventContext: { method: factor, locked: true } };
    const result = await performTwoFactorVerification(request, env, auth);
    if (result.response.ok) await check.success();
    else {
      const body = await result.response.clone().json<{ code?: string }>().catch(() => null);
      if (body?.code === "INVALID_CODE" || body?.code === "INVALID_BACKUP_CODE" || body?.code === "OTP_EXHAUSTED") {
        const locked = await check.wrong(prior ? { userId, token: prior.session.token } : pendingKey ? {
          userId, endPending: async () => {
            const { internalAdapter } = await auth.$context;
            await internalAdapter.deleteVerificationByIdentifier(pendingKey);
          },
        } : undefined);
        if (locked) return { response: locked, actorUserId: userId, eventContext: { method: factor, locked: true } };
      } else await check.cancel();
    }
    return {
      response: result.response,
      actorUserId: result.userId ?? userId,
      eventContext: { method: result.method ?? factor, ...(impersonatedBy ? { impersonatedBy } : {}) },
    };
  }, { method: factor, ...(impersonatedBy ? { impersonatedBy } : {}) });
}

async function performTwoFactorVerification(request: Request, env: Env, auth: AuthInstance): Promise<{ response: Response; userId?: string; method?: string }> {
  const verifyPath = new URL(request.url).pathname.replace(/\/+$/, "");
  let otpCode: string | undefined;
  if (verifyPath === "/api/auth/two-factor/verify-otp") {
    const body = await request.clone().json().catch(() => null) as { code?: unknown } | null;
    if (typeof body?.code === "string") otpCode = body.code;
  }
  let priorSession: Awaited<ReturnType<typeof auth.api.getSession>> | null = null;
  try { priorSession = await auth.api.getSession({ headers: request.headers }); } catch { /* Best effort. */ }
  const enrolling = verifyPath === "/api/auth/two-factor/verify-totp" ? priorSession : null;
  const wasEnabled = enrolling ? await env.DB.prepare('SELECT "twoFactorEnabled" AS enabled FROM "user" WHERE id = ?')
    .bind(enrolling.user.id).first<{ enabled: number | boolean | null }>().catch(() => null) : null;
  let response: Response;
  try {
    response = await auth.handler(request);
  } catch (error) {
    reportRequestFailure(error, "auth_handler_failed");
    return { response: Response.json({ error: "Authentication operation failed" }, { status: 500 }) };
  }
  if (!response.ok) return { response };

  let token: string | null = null;
  let userId: string | null = null;
  let issuedSession = false;
  try {
    const fromCookie = await findNewSessionFromResponse(env, response);
    token = fromCookie?.token ?? null;
    userId = fromCookie?.userId ?? null;
    issuedSession = !!fromCookie;
  } catch {
    // Falls through to the body token below.
  }
  if (!token) {
    try {
      const body = await response.clone().json() as { token?: unknown } | null;
      if (typeof body?.token === "string" && body.token.length > 0 && body.token.length <= 512) {
        token = body.token;
      }
    } catch {
      // Some successful verifications have no JSON body; userId stays null.
    }
  }
  // The proof binds only to a token that really exists in storage.
  if (token && !userId) {
    try {
      userId = await sessionUserIdForToken(env, token);
    } catch {
      userId = null;
    }
  }
  const method = verifyPath === "/api/auth/two-factor/verify-totp" ? "totp"
    : userId && otpCode ? await (await import("../mfa/otp-channel")).otpChannel(env, userId, otpCode) ?? "otp" : undefined;
  if (!token || !userId || !(await recordSessionMfaProof(env, token, userId, method))) {
    return { response: Response.json({ error: "The verification could not be recorded" }, { status: 503 }), userId: userId ?? undefined, method };
  }
  const previousToken = priorSession?.session?.token;
  if (issuedSession && priorSession?.user.id === userId && typeof previousToken === "string" && previousToken !== token) {
    try {
      // The verification endpoint authenticated the predecessor and issued this
      // successor; deletion distinguishes actual rotation from another login.
      if (await sessionUserIdForToken(env, previousToken) === null) {
        await transferVerifiedStepUpChallenge(env, userId, previousToken, token);
      }
    } catch (error) {
      reportRequestFailure(error, "mfa_state_unavailable");
      return { response: Response.json({ error: "The verification could not be recorded" }, { status: 503 }), userId, method };
    }
  }
  if (issuedSession && !priorSession) await recordLogin(env, request, userId, "password", token);
  if (enrolling && enrolling.user.id === userId && wasEnabled && !wasEnabled.enabled) {
    const current = await env.DB.prepare('SELECT "twoFactorEnabled" AS enabled FROM "user" WHERE id = ?')
      .bind(userId).first<{ enabled: number | boolean | null }>().catch(() => null);
    if (current?.enabled) await notifySecurity(env, userId, mfaEnrolledNotice);
  }
  return { response, userId, method };
}

/** Resolve the owning user of a session token directly from storage. */
async function sessionUserIdForToken(env: Env, token: string): Promise<string | null> {
  const row = await env.DB.prepare(
    'SELECT "userId" FROM "session" WHERE token = ? LIMIT 1',
  ).bind(token).first<{ userId: string }>();
  return typeof row?.userId === "string" && row.userId.length > 0 && row.userId.length <= 128 ? row.userId : null;
}

async function auditClientRegistration(
  request: Request,
  env: Env,
  auth: AuthInstance,
  eventType: string,
): Promise<Response> {
  let actorUserId: string | null = null;
  try {
    const session = await auth.api.getSession({ headers: request.headers });
    actorUserId = session?.user.id ?? null;
  } catch {
    // The temporary initial-access token may authorize the operation instead.
  }

  const eventId = crypto.randomUUID();
  try {
    await insertAuditEvent(env, {
      id: eventId,
      actor_user_id: actorUserId,
      target_user_id: null,
      event_type: eventType,
      outcome: "started",
      request_path: "/api/auth/oauth2/register",
    });
  } catch (error) {
    reportRequestFailure(error, "audit_write_failed");
    return Response.json({ error: "Audit event could not be recorded" }, { status: 503 });
  }

  let response: Response;
  try {
    response = await auth.handler(request);
  } catch (error) {
    reportRequestFailure(error, "auth_handler_failed");
    try {
      await updateAuditEvent(env, eventId, {
        actor_user_id: actorUserId,
        target_user_id: null,
        outcome: "failure",
      });
    } catch {
      // Keep the started event for later reconciliation.
    }
    return Response.json({ error: "Client registration failed" }, { status: 500 });
  }
  let registeredClientId: string | null = null;
  if (response.ok || response.status === 201) {
    try {
      const body = (await response.clone().json()) as { client_id?: unknown };
      registeredClientId = typeof body.client_id === "string" ? body.client_id : null;
    } catch {
      // Never retain the returned client secret or registration metadata.
    }
  }

  try {
    await updateAuditEvent(env, eventId, {
      actor_user_id: actorUserId,
      target_user_id: registeredClientId,
      outcome: response.ok || response.status === 201 ? "success" : "failure",
    });
  } catch (error) {
    reportRequestFailure(error, "audit_finalize_failed");
    return Response.json({ error: "Operation audit finalization failed", eventId }, { status: 503 });
  }
  return response;
}

async function denyPublicRegistration(
  request: Request,
  env: Env,
  auth: AuthInstance,
  eventType: string,
): Promise<Response> {
  // Unauthenticated callers reach this; one audit row per attempt would let
  // anyone grow the audit log without limit. Past the per-address budget the
  // attempt is refused unrecorded, as the budget row itself already counts it.
  const budget = await consumeBudget(env, `sign_up_denied:${requestClientIp(request)}`, SIGN_UP_AUDIT_PER_HOUR, HOUR_MS);
  if (!budget?.allowed) {
    return Response.json({ error: "Too many requests" }, { status: 429, headers: { "Retry-After": String(budget?.retryAfter ?? 60) } });
  }

  let actorUserId: string | null = null;
  try {
    const session = await auth.api.getSession({ headers: request.headers });
    actorUserId = session?.user.id ?? null;
  } catch {
    // The route is rejected regardless of session state.
  }

  try {
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: actorUserId,
      target_user_id: null,
      event_type: eventType,
      outcome: "failure",
      request_path: "/api/auth/sign-up/email",
    });
  } catch {
    return Response.json({ error: "Audit event could not be recorded" }, { status: 503 });
  }

  return Response.json({ error: "Not Found" }, { status: 404 });
}
