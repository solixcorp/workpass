/**
 * OpenID CIBA poll mode — backchannel authentication endpoint and the human
 * approval surface. Routes fail closed behind ENABLE_CIBA. The client posts
 * the request (client_secret_basic/post — confidential clients only; see the
 * design doc), the user acts on /ciba (the single-page app, or through the email notification)
 * and the token grant (src/oauth/extended-grants.ts) consumes the decision.
 */

import { Hono, type Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { Env } from "../env";
import { edgeClientIp } from "../security/cidr";
import { insertAuditEvent } from "../audit/store";
import { reportRequestFailure } from "../audit/request-context";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { createAuth } from "../auth/config";
import { checkOidcAccess } from "../access/oidc-gate";
import {
  createCibaRequest, decideCibaRequest, listPendingCibaRequests,
  normalizeBindingMessage, CIBA_REQUEST_TTL_SECONDS,
} from "./ciba";
import { authenticateClientSecret, clientAllowsGrant, loadRegisteredClient, readClientCredentials } from "./client-registry";
import { clientAddress, consumeBudget, firstRefusal, type Budget } from "./rate-limit";
import { userMayUseOidcClient } from "../access/policies";
import { locationGate } from "../security/location-gate";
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
  // unassigned identity never starts a request (or an email), and the client
  // cannot tell which of these it was.
  let allowed = false;
  if (user && (user.banned === 0 || user.banned === null)) {
    try {
      allowed = await userMayUseOidcClient(env, user.id, client.clientId, { requireRegistration: true });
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
  const userBudget = await withinBudget(context, `ciba:user:${user.id}`, CIBA_LIMIT_PER_USER, user.id)
    ?? await withinBudget(context, `ciba:client-user:${client.clientId}:${user.id}`, CIBA_LIMIT_PER_CLIENT_USER, user.id);
  if (userBudget) return userBudget;
  const issuance = await createCibaRequest(env, {
    clientId: client.clientId, userId: user.id, scopes: requestedScopes, bindingMessage,
  }).catch((error) => {
    reportRequestFailure(error, "oauth_ciba_issuance_failed");
    return null;
  });
  if (!issuance) return cibaError(context, 429, "invalid_request", "Too many pending approval requests");
  // Notification is best-effort: email carries the pointer, the /ciba page
  // always lists pending requests. A delivery failure is audited, not fatal.
  if (transactionEmailAvailable(env)) {
    try {
      const emailRow = await env.DB.prepare('SELECT email FROM "user" WHERE id = ?').bind(user.id)
        .first<{ email: string }>();
      if (emailRow) {
        const name = normalizeBindingMessage(await applicationName(env, client.clientId, client.name));
        const lines = [
          `${name} 앱이 내 계정으로 로그인하도록 승인을 요청했어요.`,
          ...(bindingMessage
            ? ["", "앱이 보낸 확인 문구예요. 앱이 직접 적은 내용이니, 기기나 앱 화면에 같은 문구가 보이는지 확인하세요.", `  「${bindingMessage}」`]
            : []),
          "",
          `${Math.round(CIBA_REQUEST_TTL_SECONDS / 60)}분 안에 ${new URL(env.AUTH_BASE_URL).origin}/ciba 에서 승인하거나 거절하세요.`,
          "내가 요청하지 않았다면 거절하세요.",
        ];
        await sendTransactionEmail(env, {
          to: emailRow.email,
          subject: `${name} 로그인 승인 요청`,
          text: lines.join("\n"),
        });
      }
    } catch (error) {
      console.error("CIBA notification email failed", { name: error instanceof Error ? error.name : "UnknownError" });
    }
  }
  await audit(env, { actor_user_id: user.id, target_user_id: user.id,
    event_type: "authentication.ciba.request_created", outcome: "success", request_path: path });
  return context.json({ auth_req_id: issuance.authReqId, expires_in: issuance.expiresInSeconds,
    interval: issuance.intervalSeconds }, 200, FORM_HEADERS);
});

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
  return context.json({
    requests: pending.map((request, index) => ({
      id: request.id,
      clientName: names[index],
      scopes: request.scopes,
      bindingMessage: request.bindingMessage || null,
      expiresAt: request.expiresAt,
    })),
  }, 200, FORM_HEADERS);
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
  const form = await formBody(context);
  const requestId = typeof form.request === "string" ? form.request : "";
  const decision = form.decision;
  if (!requestId || requestId.length > 64 || (decision !== "approve" && decision !== "deny")) {
    return cibaError(context, 400, "invalid_request");
  }
  const approve = decision === "approve";
  if (approve) {
    try {
      const pending = await listPendingCibaRequests(env, session.user.id);
      const target = pending.find((item) => item.id === requestId);
      if (!target) return cibaError(context, 409, "invalid_request");
      const denied = await checkOidcAccess(env, target.clientId, session, { clientIp: edgeClientIp(request.headers), request });
      if (denied) return denied;
      const location = await locationGate(env, { request, userId: session.user.id, path: context.req.path, subject: `oidc:${target.clientId}` });
      if (!location.allowed) return cibaError(context, 403, "access_denied", "Sign-in is not allowed from this location");
    } catch (error) {
      reportRequestFailure(error, "oauth_policy_unavailable");
      return cibaError(context, 503, "temporarily_unavailable", "Authorization policy unavailable");
    }
  }
  const decided = await decideCibaRequest(env, requestId, session.user.id, approve, session.session.id).catch((error) => {
    reportRequestFailure(error, "oauth_decision_failed");
    return false;
  });
  await audit(env, {
    actor_user_id: session.user.id, target_user_id: session.user.id,
    event_type: approve ? "authentication.ciba.approved" : "authentication.ciba.denied",
    outcome: decided ? "success" : "failure",
    request_path: "/api/ciba/decide",
  });
  if ((context.req.header("content-type") ?? "").includes("application/json")) {
    return decided
      ? context.json({ status: approve ? "approved" : "denied" }, 200, FORM_HEADERS)
      : cibaError(context, 409, "invalid_request", "Unknown, expired, or already-decided request");
  }
  return context.redirect("/ciba", 303);
});
