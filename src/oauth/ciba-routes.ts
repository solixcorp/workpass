/**
 * OpenID CIBA poll mode — backchannel authentication endpoint and the human
 * approval surface. Routes fail closed behind ENABLE_CIBA. The client posts
 * the request (client_secret_basic/post — confidential clients only; see the
 * design doc), the user acts on /ciba (the single-page app; an in-app notice
 * links there), approving only from a registered approval device, and the token
 * grant (src/oauth/extended-grants.ts) consumes the decision.
 */

import { Hono, type Context } from "hono";
import { recordFirstAppAccess } from "../security/first-app-access";
import { recordAppActivity } from "../applications/activity-store";
import { CIBA_GRANT } from "./ciba";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { Env } from "../env";
import { edgeClientIp } from "../security/cidr";
import { insertAuditEvent } from "../audit/store";
import { afterResponse, noteAuditClient, reportRequestFailure } from "../audit/request-context";
import { createAuth } from "../auth/config";
import { notifyUser } from "../users/notifications";
import { checkOidcAccess } from "../access/oidc-gate";
import { browserOpening, gateAppOpening, openingMfaMethod } from "../access/app-opening";
import { workpassClientId } from "../auth/workpass";
import {
  CibaPendingLimit, cibaApprovalMessage, createCibaRequest, decideCibaRequest, listPendingCibaRequests,
  normalizeBindingMessage, sha256Hex, VERIFICATION_NUMBER,
} from "./ciba";
import { hasApprovalDevice, provenDeviceKind, verifyDeviceSignature } from "../mfa/push-store";
import { answeringFrom, mayApprove } from "../mfa/device-kind";
import { cibaNotice, cibaTarget, deliverApprovalRequest, storedDeliveries } from "../mfa/approval-delivery";
import { owesSecondFactor } from "../mfa/push-routes";
import { sessionChallengeBlocks } from "../security/step-up";
import { authenticateClientSecret, clientAllowsGrant, loadRegisteredClient, readClientCredentials } from "./client-registry";
import { clientAddress, consumeBudget, firstRefusal, type Budget } from "./rate-limit";
import { userMayUseOidcClient } from "../access/policies";
import { locationForApp } from "../security/location-gate";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";

type FormBody = Record<string, string | File>;

/** Clients post forms; the approval page posts JSON. */
async function formBody(context: Context<{ Bindings: Env }>): Promise<FormBody> {
  if ((context.req.header("content-type") ?? "").includes("application/json")) {
    const body = await context.req.json().catch(() => ({})) as unknown;
    return (body && typeof body === "object" && !Array.isArray(body) ? body : {}) as FormBody;
  }
  return await context.req.parseBody().catch(() => ({})) as FormBody;
}

export const cibaRoutes = new Hono<{ Bindings: Env }>();

const FORM_HEADERS = { "Cache-Control": "no-store" };

function enabled(env: Env): boolean {
  return env.ENABLE_CIBA === "true";
}

async function audit(env: Env, event: Omit<Parameters<typeof insertAuditEvent>[1], "id">): Promise<void> {
  await insertAuditEvent(env, { id: crypto.randomUUID(), ...event });
}

function cibaError(context: Context<{ Bindings: Env }>, status: ContentfulStatusCode, error: string, description?: string): Response {
  return context.json(description ? { error, error_description: description } : { error }, status, FORM_HEADERS);
}

/** Requests per client address, client, user, and (client, user) in one window. */
const CIBA_WINDOW_SECONDS = 600;
const CIBA_LIMIT_PER_ADDRESS = 120;
const CIBA_LIMIT_PER_CLIENT = 120;
const CIBA_LIMIT_PER_USER = 20;
const CIBA_LIMIT_PER_CLIENT_USER = 10;

/** The name a user knows the client by: its application, else its registration. */
async function applicationName(env: Env, clientId: string, fallback: string): Promise<string> {
  const row = await env.DB.prepare(
    "SELECT name FROM applications WHERE protocol = 'oidc' AND binding = ? ORDER BY slug LIMIT 1",
  ).bind(clientId).first<{ name: string }>();
  return row?.name ?? fallback;
}

/** OpenID CIBA Core §7.1 backchannel authentication endpoint. */
cibaRoutes.post("/api/auth/oauth2/bc-authorize", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const path = "/api/auth/oauth2/bc-authorize";
  // Before client authentication, so failed attempts cannot flood the audit log.
  const addressBudget = await withinBudget(context, `ciba:address:${clientAddress(context.req.raw)}`, CIBA_LIMIT_PER_ADDRESS, null);
  if (addressBudget) return addressBudget;
  const form = await formBody(context);
  // client_secret_basic / client_secret_post only, matching the registration
  // like the token endpoint; a header that does not decode is invalid_client.
  const credentials = readClientCredentials(context.req.header("authorization"), form);
  if (!credentials.clientId || credentials.clientId.length > 200) {
    return cibaError(context, 401, "invalid_client");
  }
  const client = await loadRegisteredClient(env, credentials.clientId);
  if (!client || client.disabled) return cibaError(context, 401, "invalid_client");
  // CIBA clients are confidential; public clients are not a CIBA surface.
  if (client.tokenEndpointAuthMethod === "none" || !(await authenticateClientSecret(client, credentials))) {
    await audit(env, { actor_user_id: null, target_user_id: null,
      event_type: "authentication.ciba.client_auth_failed", outcome: "failure", request_path: path });
    return cibaError(context, 401, "invalid_client");
  }
  noteAuditClient(client.clientId, client.name);
  if (!clientAllowsGrant(client.grantTypes, "urn:openid:params:grant-type:ciba")) {
    return cibaError(context, 403, "unauthorized_client");
  }
  const clientBudget = await withinBudget(context, `ciba:client:${client.clientId}`, CIBA_LIMIT_PER_CLIENT, null);
  if (clientBudget) return clientBudget;
  const loginHint = typeof form.login_hint === "string" ? form.login_hint.trim() : "";
  const scope = typeof form.scope === "string" ? form.scope : "";
  if (!loginHint || loginHint.length > 256 || !scope) {
    return cibaError(context, 400, "invalid_request", "scope and login_hint are required");
  }
  const requestedScopes = scope.split(" ").filter((entry) => entry.length > 0);
  if (client.scopes && client.scopes.length > 0 && requestedScopes.some((entry) => !client.scopes!.includes(entry))) {
    return cibaError(context, 400, "invalid_scope");
  }
  const bindingMessage = normalizeBindingMessage(typeof form.binding_message === "string" ? form.binding_message : undefined);
  const users = await env.DB.prepare(
    `SELECT id, banned FROM "user" WHERE email = ? OR username = ? ORDER BY (email = ?) DESC LIMIT 2`,
  ).bind(loginHint, loginHint, loginHint).all<{ id: string; banned: number | null }>();
  const user = users.results.length === 1 ? users.results[0] : null;
  // Fail closed, and answer alike: an ambiguous, unknown, banned or
  // unassigned identity, or one without an approval device to approve on, never
  // starts a request (or a notice), and the client cannot tell which it was.
  let allowed = false;
  let device = false;
  if (user && (user.banned === 0 || user.banned === null)) {
    try {
      allowed = await userMayUseOidcClient(env, user.id, client.clientId, { requireRegistration: true });
      device = allowed && await hasApprovalDevice(env, user.id);
    } catch (error) {
      reportRequestFailure(error, "oauth_policy_unavailable");
      return cibaError(context, 503, "temporarily_unavailable", "Authorization policy unavailable");
    }
  }
  if (!user || !allowed) {
    await audit(env, { actor_user_id: null, target_user_id: null,
      event_type: "authentication.ciba.unknown_or_banned_user", outcome: "failure", request_path: path });
    return cibaError(context, 400, "unknown_user_id");
  }
  if (!device) {
    // Only the audit log, which an administrator reads, says why.
    await audit(env, { actor_user_id: null, target_user_id: user.id,
      event_type: "authentication.ciba.no_approval_device", outcome: "failure", request_path: path });
    return cibaError(context, 400, "unknown_user_id");
  }
  const userBudget = await withinBudget(context, `ciba:user:${user.id}`, CIBA_LIMIT_PER_USER, user.id)
    ?? await withinBudget(context, `ciba:client-user:${client.clientId}:${user.id}`, CIBA_LIMIT_PER_CLIENT_USER, user.id);
  if (userBudget) return userBudget;
  let issuance: Awaited<ReturnType<typeof createCibaRequest>>;
  try {
    issuance = await createCibaRequest(env, { clientId: client.clientId, userId: user.id, scopes: requestedScopes, bindingMessage });
  } catch (error) {
    if (error instanceof CibaPendingLimit) return cibaError(context, 429, "invalid_request", "Too many pending approval requests");
    reportRequestFailure(error, "oauth_ciba_issuance_failed");
    return cibaError(context, 503, "temporarily_unavailable", "Approval requests are temporarily unavailable");
  }
  await audit(env, { actor_user_id: user.id, target_user_id: user.id,
    event_type: "authentication.ciba.request_created", outcome: "success", request_path: path });
  await tellOwner(env, user.id, client, issuance.authReqId);
  // The app must show the number on its own screen: the person taps the same one, of three, to approve.
  return context.json({ auth_req_id: issuance.authReqId, verification_number: issuance.verificationNumber, expires_in: issuance.expiresInSeconds,
    interval: issuance.intervalSeconds }, 200, FORM_HEADERS);
});

/**
 * Best effort, never by mail (approving happens on an approval device, never through something sent): an in-app
 * notice, and the approval devices are told as for a sign-in (src/mfa/approval-delivery.ts), by text and
 * notification where they can be. The /ciba page lists the request either way. Nothing carries the number, and the
 * client's answer is the same whatever was sent.
 */
async function tellOwner(env: Env, userId: string, client: { clientId: string; name: string }, authReqId: string): Promise<void> {
  try {
    const app = normalizeBindingMessage(await applicationName(env, client.clientId, client.name));
    const digest = await sha256Hex(authReqId);
    const link = `/ciba?request=${digest}`;
    await notifyUser(env, userId, { kind: "sign_in_request", title: `${app} 로그인 승인 요청`, body: "승인 기기에서 앱 화면에 보이는 숫자를 누르면 승인돼요.", link });
    await deliverApprovalRequest(env, { userId, notice: cibaNotice(app, link), target: cibaTarget(env, digest) });
  } catch (error) {
    console.error("CIBA notification failed", { name: error instanceof Error ? error.name : "UnknownError" });
  }
}

/**
 * Count one request; answer 429 past the limit (503 when the counter cannot
 * be read). Only the first refusal in a window is audited.
 */
async function withinBudget(context: Context<{ Bindings: Env }>, key: string, limit: number, userId: string | null): Promise<Response | null> {
  let budget: Budget;
  try {
    budget = await consumeBudget(context.env, key, limit, CIBA_WINDOW_SECONDS);
  } catch (error) {
    reportRequestFailure(error, "oauth_rate_budget_failed");
    return cibaError(context, 503, "temporarily_unavailable");
  }
  if (budget.allowed) return null;
  if (firstRefusal(budget, limit)) {
    await audit(context.env, { actor_user_id: userId, target_user_id: userId,
      event_type: "authentication.ciba.rate_limited", outcome: "failure", request_path: "/api/auth/oauth2/bc-authorize" });
  }
  return context.json({ error: "slow_down", error_description: "Too many requests" }, 429,
    { ...FORM_HEADERS, "Retry-After": String(budget.retryAfterSeconds) });
}

/** The signed-in user's pending requests, for the approval page. */
cibaRoutes.get("/api/ciba/pending", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const session = await createAuth(env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return cibaError(context, 401, "invalid_request", "Sign in through your organization's portal first");
  const binding = await enforceAuthenticatedSessionGeoBinding(env, context.req.raw, session);
  if (binding) return binding;
  const pending = await listPendingCibaRequests(env, session.user.id);
  const names = await Promise.all(pending.map(async (request) =>
    applicationName(env, request.clientId, (await loadRegisteredClient(env, request.clientId))?.name ?? request.clientId)));
  // The names of the devices it went to, only for a session past its own second factor.
  const told = pending.length > 0 && !await owesSecondFactor(env, session, session.session.token);
  return context.json({
    requests: pending.map((request, index) => ({
      id: request.id,
      clientName: names[index],
      scopes: request.scopes,
      bindingMessage: request.bindingMessage || null,
      // Unmarked, in the order stored: which is right only the app's screen says.
      numbers: request.numberOptions ?? [],
      createdAt: request.createdAt,
      expiresAt: request.expiresAt,
      // Which devices were told, so a browser that cannot approve says where to.
      ...(told ? { deliveries: storedDeliveries(request.deliveries) ?? [] } : {}),
    })),
  }, 200, FORM_HEADERS);
});

/** Tell the devices again ("다시 보내기"), from a browser that cannot approve; under the same limits as the first time. */
cibaRoutes.post("/api/ciba/requests/:id/resend", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  if (context.req.header("origin") !== new URL(env.AUTH_BASE_URL).origin) return cibaError(context, 403, "access_denied");
  const session = await createAuth(env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return cibaError(context, 401, "invalid_request", "Sign in through your organization's portal first");
  const binding = await enforceAuthenticatedSessionGeoBinding(env, context.req.raw, session);
  if (binding) return binding;
  if (await owesSecondFactor(env, session, session.session.token)) return context.json({ error: "access_denied", reason: "mfa_required" }, 403, FORM_HEADERS);
  const target = (await listPendingCibaRequests(env, session.user.id)).find((request) => request.id === context.req.param("id"));
  if (!target) return cibaError(context, 409, "invalid_request");
  const client = await loadRegisteredClient(env, target.clientId);
  const app = normalizeBindingMessage(await applicationName(env, target.clientId, client?.name ?? target.clientId));
  const deliveries = await deliverApprovalRequest(env, { userId: session.user.id, notice: cibaNotice(app, `/ciba?request=${target.id}`), target: cibaTarget(env, target.id) });
  return context.json({ deliveries }, 200, FORM_HEADERS);
});

/** The approval page posts here; a plain form post still works and goes back to /ciba. */
cibaRoutes.post("/api/ciba/decide", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const request = context.req.raw;
  if (request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) return cibaError(context, 403, "access_denied");
  const auth = createAuth(env);
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return cibaError(context, 401, "invalid_request", "Sign in through your organization's portal first");
  const binding = await enforceAuthenticatedSessionGeoBinding(env, request, session);
  if (binding) return binding;
  const originalForm = request.clone();
  const form = await formBody(context);
  const requestId = typeof form.request === "string" ? form.request : "";
  const decision = form.decision;
  if (!requestId || requestId.length > 64 || (decision !== "approve" && decision !== "deny")) {
    return cibaError(context, 400, "invalid_request");
  }
  const approve = decision === "approve";
  const number = approve && typeof form.number === "string" ? form.number : null;
  // A slip that cannot be the number at all costs nothing.
  if (approve && (number === null || !VERIFICATION_NUMBER.test(number))) {
    return cibaError(context, 400, "invalid_request", "Choose one of the numbers shown");
  }
  let openingMethod: string | null = null;
  let approvedClient: string | null = null;
  let deviceId: string | null = null;
  if (approve) {
    try {
      const pending = await listPendingCibaRequests(env, session.user.id);
      const target = pending.find((item) => item.id === requestId);
      if (!target) return cibaError(context, 409, "invalid_request");
      if (!target.numberOptions?.includes(number!)) return cibaError(context, 400, "invalid_request", "Choose one of the numbers shown");
      // Only an approval device of this user approves, with a signature of exactly this answer. A device check
      // below holds this body, signature included, and replays it.
      const proof = await verifyDeviceSignature(env, session.user.id, form.deviceId, form.signature, cibaApprovalMessage(requestId, number!));
      if (proof !== "valid") return deviceRefusal(context, proof);
      deviceId = form.deviceId as string;
      // Only a phone or tablet approves, answering from a browser that says it is one (src/mfa/device-kind.ts).
      const kind = await provenDeviceKind(env, session.user.id, deviceId, context.req.header("user-agent"));
      if (!kind) return deviceRefusal(context, "no_device");
      if (!mayApprove(kind, answeringFrom(context.req.header("user-agent")))) return context.json({ error: "access_denied", reason: "phone_only" }, 403, FORM_HEADERS);
      const subject = `oidc:${target.clientId}`;
      if (target.clientId !== await workpassClientId(env)) {
        const check = await gateAppOpening(env, request, session, subject, {
          passive: !browserOpening(request), body: await originalForm.text(),
          delivery: context.req.header("content-type")?.includes("application/json") ? "json" : "navigate", sensitive: true,
        });
        if (check) return check;
        openingMethod = openingMfaMethod(request, session, subject);
      }
      // The SQL decision is where the signed choice becomes a proof, if the number matches.
      const denied = await checkOidcAccess(env, target.clientId, session, {
        clientIp: edgeClientIp(request.headers), request, grantProof: { method: "push", verifiedAt: Date.now() },
      });
      if (denied) {
        recordAppActivity(env, { subject, userId: session.user.id, kind: "authorization", method: CIBA_GRANT, reason: "app-policy-denied" });
        return denied;
      }
      const location = await locationForApp(env, { request, userId: session.user.id, path: context.req.path, subject: `oidc:${target.clientId}` });
      if (!location.allowed) {
        recordAppActivity(env, { subject, userId: session.user.id, kind: "authorization", method: CIBA_GRANT, reason: "location-denied" });
        return cibaError(context, 403, "access_denied", "Sign-in is not allowed from this location");
      }
      // What takes the place of the factor for sign-in does not do so here.
      if (await owesSecondFactor(env, session, session.session.token)) {
        const reason = await sessionChallengeBlocks(env, session.session.token) ? "step_up_required" : "mfa_required";
        recordAppActivity(env, { subject, userId: session.user.id, kind: "authorization", method: CIBA_GRANT, reason });
        return context.json({ error: "access_denied", reason }, 403, FORM_HEADERS);
      }
      approvedClient = target.clientId;
    } catch (error) {
      reportRequestFailure(error, "oauth_policy_unavailable");
      return cibaError(context, 503, "temporarily_unavailable", "Authorization policy unavailable");
    }
  }
  let decided: "approved" | "denied" | null;
  try {
    decided = await decideCibaRequest(env, requestId, session.user.id,
      approve ? { number: number!, deviceId: deviceId!, sessionToken: session.session.token, answering: answeringFrom(context.req.header("user-agent")) } : null,
      session.session.id, openingMethod);
    // The statement requires the device and the factor again: a device revoked or a check owed since they were
    // looked at above approves nothing, and the request stays open.
    if (approve && decided === null) {
      const device = await env.DB.prepare("SELECT 1 FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
        .bind(deviceId, session.user.id).first();
      if (!device) return deviceRefusal(context, "no_device");
      if (await sessionChallengeBlocks(env, session.session.token)) return context.json({ error: "access_denied", reason: "step_up_required" }, 403, FORM_HEADERS);
    }
  } catch (error) {
    reportRequestFailure(error, "oauth_decision_failed");
    return cibaError(context, 503, "temporarily_unavailable");
  }
  const wrongNumber = approve && decided === "denied";
  await audit(env, {
    actor_user_id: session.user.id, target_user_id: session.user.id,
    event_type: wrongNumber ? "authentication.ciba.wrong_number" : approve ? "authentication.ciba.approved" : "authentication.ciba.denied",
    outcome: decided && !wrongNumber ? "success" : "failure",
    request_path: "/api/ciba/decide",
    ...(decided === "approved" ? { event_context: { method: "push" } } : {}),
  });
  if (decided === "approved" && deviceId) {
    await env.DB.prepare("UPDATE mfa_push_devices SET last_used_at = ? WHERE id = ? AND user_id = ?")
      .bind(new Date().toISOString(), deviceId, session.user.id).run().catch(() => undefined);
  }
  if (decided === "approved" && approvedClient) {
    await recordFirstAppAccess(env, { userId: session.user.id, protocol: "oidc", binding: approvedClient, path: context.req.path });
  }
  if (decided) void afterResponse(async () => {
    const clientId = approvedClient ?? (await env.DB.prepare("SELECT client_id FROM oauth_ciba_requests WHERE id = ? AND user_id = ?")
      .bind(requestId, session.user.id).first<{ client_id: string }>())?.client_id;
    if (clientId) recordAppActivity(env, { subject: `oidc:${clientId}`, userId: session.user.id, kind: "authorization", method: CIBA_GRANT,
      ...(decided === "denied" ? { reason: wrongNumber ? "wrong-number" : "consent-denied" } : {}) });
  });
  if ((context.req.header("content-type") ?? "").includes("application/json")) {
    return decided
      ? context.json(wrongNumber ? { status: decided, reason: "wrong_number" } : { status: decided }, 200, FORM_HEADERS)
      : cibaError(context, 409, "invalid_request", "Unknown, expired, or already-decided request");
  }
  return context.redirect("/ciba", 303);
});

/**
 * 403 for an approval without a valid approval-device signature. The reason tells the page to show what this
 * browser can do (deny, or register); nothing is changed, so the request stays open.
 */
function deviceRefusal(context: Context<{ Bindings: Env }>, proof: "no_device" | "invalid_signature"): Response {
  return context.json({ error: "access_denied", reason: proof === "no_device" ? "approval_device_required" : "invalid_device_signature" }, 403, FORM_HEADERS);
}
