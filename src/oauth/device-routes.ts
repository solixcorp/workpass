/**
 * RFC 8628 Device Authorization Grant — authorization endpoint, human approval
 * surface, and the verification page. Routes fail closed behind
 * ENABLE_DEVICE_FLOW. The device hits POST /oauth2/device/authorize (public,
 * client_id + scope); the human opens /device (the single-page app), signs in if needed, types
 * the user code, and approves or denies. Approval binds the grant to the
 * approving user and session; the token grant (src/oauth/extended-grants.ts)
 * consumes it exactly once.
 */

import { Hono, type Context } from "hono";
import { recordFirstAppAccess } from "../security/first-app-access";
import { recordAppActivity } from "../applications/activity-store";
import type { Env } from "../env";
import { edgeClientIp } from "../security/cidr";
import { insertAuditEvent } from "../audit/store";
import { afterResponse, noteAuditClient, reportRequestFailure } from "../audit/request-context";
import { DEVICE_CODE_GRANT } from "./device-flow";
import { createAuth } from "../auth/config";
import { checkOidcAccess } from "../access/oidc-gate";
import { browserOpening, gateAppOpening, isAppOpeningResume, openingMfaMethod } from "../access/app-opening";
import { workpassClientId } from "../auth/workpass";
import { hasEnabledOidcApplication } from "../access/policies";
import { locationForApp, locationGate } from "../security/location-gate";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { sessionChallengeBlocks } from "../security/step-up";
import { describeDevice } from "../users/device";
import { requestDevice } from "../users/device-model";
import {
  createDeviceGrant, decideDeviceGrant, loadDeviceGrantByUserCode, normalizeUserCode,
} from "./device-flow";
import { authenticateClientSecret, clientAllowsGrant, loadRegisteredClient, readClientCredentials } from "./client-registry";
import { clientAddress, consumeBudget, firstRefusal, type Budget } from "./rate-limit";

type FormBody = Record<string, string | File>;

/** The device posts a form; the approval page posts JSON. */
async function formBody(context: Context<{ Bindings: Env }>): Promise<FormBody> {
  if ((context.req.header("content-type") ?? "").includes("application/json")) {
    const body = await context.req.json().catch(() => ({})) as unknown;
    return (body && typeof body === "object" && !Array.isArray(body) ? body : {}) as FormBody;
  }
  return await context.req.parseBody().catch(() => ({})) as FormBody;
}

export const deviceFlowRoutes = new Hono<{ Bindings: Env }>();

function enabled(env: Env): boolean {
  return env.ENABLE_DEVICE_FLOW === "true";
}

const FORM_HEADERS = { "Cache-Control": "no-store" };

async function audit(env: Env, event: Omit<Parameters<typeof insertAuditEvent>[1], "id">): Promise<void> {
  await insertAuditEvent(env, { id: crypto.randomUUID(), ...event });
}

/** Requests per client address, and per client, in one window. */
const DEVICE_WINDOW_SECONDS = 600;
const DEVICE_LIMIT_PER_ADDRESS = 30;
const DEVICE_LIMIT_PER_CLIENT = 120;
/** Code lookups and decisions by one signed-in user in one window. */
const DEVICE_LIMIT_PER_USER = 30;

/**
 * Count one request; answer 429 past the limit (503 when the counter cannot be
 * read). Only the first refusal in a window is audited, so a flood cannot
 * write one audit row per request.
 */
async function overBudget(
  context: Context<{ Bindings: Env }>, key: string, limit: number, requestPath: string, actor: string | null,
): Promise<Response | null> {
  let budget: Budget;
  try {
    budget = await consumeBudget(context.env, key, limit, DEVICE_WINDOW_SECONDS);
  } catch (error) {
    reportRequestFailure(error, "oauth_rate_budget_failed");
    return context.json({ error: "temporarily_unavailable" }, 503, FORM_HEADERS);
  }
  if (budget.allowed) return null;
  if (firstRefusal(budget, limit)) {
    await audit(context.env, { actor_user_id: actor, target_user_id: actor,
      event_type: "authentication.device_flow.rate_limited", outcome: "failure", request_path: requestPath });
  }
  return context.json({ error: "slow_down", error_description: "Too many requests" }, 429,
    { ...FORM_HEADERS, "Retry-After": String(budget.retryAfterSeconds) });
}

/** RFC 8628 §3.1. Public clients send client_id alone; a confidential client
 * authenticates exactly as at the token endpoint, so its client_id alone
 * cannot start (or crowd out) device grants. */
deviceFlowRoutes.post("/api/auth/oauth2/device/authorize", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const path = "/api/auth/oauth2/device/authorize";
  const limited = await overBudget(context, `device-authorize:address:${clientAddress(context.req.raw)}`, DEVICE_LIMIT_PER_ADDRESS, path, null);
  if (limited) return limited;
  const form = (await formBody(context)) as FormBody;
  const credentials = readClientCredentials(context.req.header("authorization"), form);
  const clientId = credentials.clientId;
  const scope = typeof form.scope === "string" ? form.scope : "";
  if (!clientId || clientId.length > 200) {
    // RFC 6749 §5.2: 401 when the client tried to authenticate with the header.
    return context.json({ error: "invalid_client" }, context.req.header("authorization") ? 401 : 400, FORM_HEADERS);
  }
  if (!scope || scope.length > 512) {
    return context.json({ error: "invalid_scope", error_description: "scope is required" }, 400, FORM_HEADERS);
  }
  const client = await loadRegisteredClient(env, clientId);
  if (!client || client.disabled || !clientAllowsGrant(client.grantTypes, "urn:ietf:params:oauth:grant-type:device_code")) {
    return context.json({ error: "unauthorized_client" }, 400, FORM_HEADERS);
  }
  if (client.tokenEndpointAuthMethod !== "none" && !(await authenticateClientSecret(client, credentials))) {
    await audit(env, { actor_user_id: null, target_user_id: null,
      event_type: "authentication.device_flow.client_auth_failed", outcome: "failure", request_path: path });
    return context.json({ error: "invalid_client" }, 401, FORM_HEADERS);
  }
  if (client.tokenEndpointAuthMethod !== "none") noteAuditClient(client.clientId, client.name);
  const clientLimited = await overBudget(context, `device-authorize:client:${clientId}`, DEVICE_LIMIT_PER_CLIENT, path, null);
  if (clientLimited) return clientLimited;
  const requestedScopes = scope.split(" ").filter((entry) => entry.length > 0);
  const allowedScopes = client.scopes;
  if (allowedScopes && allowedScopes.length > 0 && requestedScopes.some((entry: string) => !allowedScopes.includes(entry))) {
    return context.json({ error: "invalid_scope" }, 400, FORM_HEADERS);
  }
  const request = context.req.raw;
  if (!(await hasEnabledOidcApplication(env, clientId))) {
    return context.json({ error: "unauthorized_client" }, 400, FORM_HEADERS);
  }
  // Device clients can authorize without an end-user session. Check it when present.
  const session = request.headers.has("cookie") ? await createAuth(env).api.getSession({ headers: request.headers }) : null;
  if (session) {
    const binding = await enforceAuthenticatedSessionGeoBinding(env, request, session);
    if (binding) return binding;
    if (await sessionChallengeBlocks(env, session.session.token)) {
      return context.json({ error: "access_denied", reason: "step_up_required" }, 403, FORM_HEADERS);
    }
  }
  const location = await locationGate(env, { request, userId: session?.user.id ?? null, path, subject: `oidc:${clientId}` });
  if (!location.allowed) return context.json({ error: "access_denied", reason: "location_denied" }, 403, FORM_HEADERS);
  const cf = request.cf;
  const device = describeDevice(request.headers.get("user-agent"));
  const issuance = await createDeviceGrant(env, clientId, requestedScopes, {
    city: typeof cf?.city === "string" ? cf.city.slice(0, 120) : null,
    country: typeof cf?.country === "string" && /^[A-Z]{2}$/.test(cf.country) && !["XX", "T1"].includes(cf.country) ? cf.country : null,
    device: device.os !== "알 수 없는 기기" || device.browser ? requestDevice(request.headers).label : null,
  }).catch((error) => {
    reportRequestFailure(error, "oauth_device_issuance_failed");
    return null;
  });
  if (!issuance) {
    // A storage failure (or an eviction race lost three times) is transient.
    return context.json({ error: "temporarily_unavailable", error_description: "Device registration is temporarily unavailable" }, 503, FORM_HEADERS);
  }
  const verificationUri = `${new URL(env.AUTH_BASE_URL).origin}/device`;
  await audit(env, { actor_user_id: null, target_user_id: null,
    event_type: "authentication.device_flow.authorize", outcome: "success", request_path: "/api/auth/oauth2/device/authorize" });
  return context.json({
    device_code: issuance.deviceCode,
    user_code: issuance.userCode,
    verification_uri: verificationUri,
    verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(issuance.userCode)}`,
    expires_in: issuance.expiresInSeconds,
    interval: issuance.intervalSeconds,
  }, 200, FORM_HEADERS);
});

/** State query for the approval page: pending grant details for one code.
 * Session-required: only a signed-in user learns what a code is for, so the
 * endpoint cannot be probed without a portal session. */
deviceFlowRoutes.post("/api/device/flow/verify", async (context) => {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const auth = createAuth(env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "unauthorized" }, 401);
  const binding = await enforceAuthenticatedSessionGeoBinding(env, context.req.raw, session);
  if (binding) return binding;
  // Codes are guessable in bulk only by asking often: one budget per user
  // covers lookups and decisions.
  const limited = await overBudget(context, `device-user:${session.user.id}`, DEVICE_LIMIT_PER_USER, "/api/device/flow/verify", session.user.id);
  if (limited) return limited;
  const form = (await formBody(context).catch(() => ({}))) as Record<string, unknown>;
  const userCodeRaw = form.user_code as string | undefined;
  const userCode = typeof userCodeRaw === "string" ? normalizeUserCode(userCodeRaw) : "";
  if (!userCode || userCode.length > 16) {
    await audit(env, { actor_user_id: null, target_user_id: null,
      event_type: "authentication.device_flow.verify_failed", outcome: "failure", request_path: "/api/device/flow/verify" });
    return context.json({ error: "invalid_request" }, 400);
  }
  const grant = await loadDeviceGrantByUserCode(env, userCode).catch((error) => {
    reportRequestFailure(error, "oauth_device_lookup_failed");
    return null;
  });
  if (!grant) {
    await audit(env, { actor_user_id: null, target_user_id: null,
      event_type: "authentication.device_flow.verify_failed", outcome: "failure", request_path: "/api/device/flow/verify" });
    return context.json({ error: "invalid_request", error_description: "Unknown or expired user code" }, 404);
  }
  if (grant.status !== "pending") {
    return context.json({ error: "invalid_request", error_description: "This request was already decided" }, 409);
  }
  const app = await env.DB.prepare("SELECT name FROM applications WHERE protocol = 'oidc' AND binding = ? ORDER BY slug LIMIT 1")
    .bind(grant.clientId).first<{ name: string }>();
  const name = app?.name ?? (await loadRegisteredClient(env, grant.clientId))?.name ?? grant.clientId;
  return context.json({
    client_name: name,
    scopes: grant.scopes,
    expires_in: Math.max(0, Math.ceil((grant.expiresAt - Date.now()) / 1000)),
    request_context: grant.requestContext ?? null,
  }, 200, FORM_HEADERS);
});

async function decide(context: Context<{ Bindings: Env }>, approve: boolean): Promise<Response> {
  const env = context.env;
  if (!enabled(env)) return context.notFound();
  const request = context.req.raw;
  if (request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
    return context.json({ error: "access_denied" }, 403, FORM_HEADERS);
  }
  const auth = createAuth(env);
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return context.json({ error: "unauthorized" }, 401);
  const binding = await enforceAuthenticatedSessionGeoBinding(env, request, session);
  if (binding) return binding;
  const path = context.req.path;
  const limited = !isAppOpeningResume(request) && await overBudget(context, `device-user:${session.user.id}`, DEVICE_LIMIT_PER_USER, path, session.user.id);
  if (limited) return limited;
  const originalForm = request.clone();
  const form = (await formBody(context).catch(() => ({}))) as Record<string, unknown>;
  const userCodeRaw = form.user_code as string | undefined;
  const userCode = typeof userCodeRaw === "string" ? normalizeUserCode(userCodeRaw) : "";
  if (!userCode) return context.json({ error: "invalid_request" }, 400);
  let approvalMfaMethod: string | null = null;
  let approvedClient: string | null = null;
  if (approve) {
    try {
      const grant = await loadDeviceGrantByUserCode(env, userCode);
      if (!grant || grant.status !== "pending") return context.json({ error: "invalid_request" }, 409);
      const subject = `oidc:${grant.clientId}`;
      if (grant.clientId !== await workpassClientId(env)) {
        const check = await gateAppOpening(env, request, session, subject, {
          passive: !browserOpening(request), body: await originalForm.text(), delivery: "json",
        });
        if (check) return check;
        approvalMfaMethod = openingMfaMethod(request, session, subject);
      }
      const denied = await checkOidcAccess(env, grant.clientId, session, { clientIp: edgeClientIp(request.headers), request });
      if (denied) {
        recordAppActivity(env, { subject, userId: session.user.id, kind: "authorization", method: DEVICE_CODE_GRANT, reason: "app-policy-denied" });
        return denied;
      }
      const location = await locationForApp(env, { request, userId: session.user.id, path, subject: `oidc:${grant.clientId}` });
      if (!location.allowed) {
        recordAppActivity(env, { subject, userId: session.user.id, kind: "authorization", method: DEVICE_CODE_GRANT, reason: "location-denied" });
        return context.json({ error: "access_denied", reason: "location_denied" }, 403, FORM_HEADERS);
      }
      approvedClient = grant.clientId;
    } catch (error) {
      reportRequestFailure(error, "oauth_policy_unavailable");
      return context.json({ error: "Authorization policy unavailable" }, 503);
    }
  }
  const decided = await decideDeviceGrant(env, userCode, approve, session.user.id, session.session.id, approvalMfaMethod).catch((error) => {
    reportRequestFailure(error, "oauth_decision_failed");
    return false;
  });
  await audit(env, {
    actor_user_id: session.user.id, target_user_id: session.user.id,
    event_type: approve ? "authentication.device_flow.approved" : "authentication.device_flow.denied",
    outcome: decided ? "success" : "failure",
    request_path: path,
  });
  if (!decided) return context.json({ error: "invalid_request", error_description: "Unknown, expired, or already-decided request" }, 409);
  void afterResponse(async () => {
    const clientId = approvedClient ?? (await loadDeviceGrantByUserCode(env, userCode))?.clientId;
    if (clientId) recordAppActivity(env, { subject: `oidc:${clientId}`, userId: session.user.id, kind: "authorization",
      method: DEVICE_CODE_GRANT, ...(approve ? {} : { reason: "consent-denied" }) });
  });
  if (approvedClient) await recordFirstAppAccess(env, { userId: session.user.id, protocol: "oidc", binding: approvedClient, path });
  return context.json({ status: approve ? "approved" : "denied" });
}

deviceFlowRoutes.post("/api/device/flow/approve", async (context) => decide(context, true));

deviceFlowRoutes.post("/api/device/flow/deny", async (context) => decide(context, false));
