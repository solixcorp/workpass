import type { Env } from "../env";
import { consumeBudget, requestClientIp } from "../security/rate-budget";
import { auditContextForRequest, auditRequestContext, reportRequestFailure, requestFailureDetails } from "./request-context";
import { insertAuditEvent } from "./store";

const WINDOW_MS = 60_000;
const FAILURES_PER_CLIENT = 5;
const FAILURES_GLOBAL = 100;
const OAUTH_REDIRECT_PATH = /^\/(?:api\/auth\/oauth2|oauth2\/v1)(?:\/|$)/;
const PROTOCOL_PATH = /^\/(?:api\/auth\/(?:oauth2|jwks)|oauth2\/v1|\.well-known\/(?:openid-configuration|oauth-authorization-server|webfinger)|api\/oauth1\/(?:initiate|authorize|token)|scim\/v2|saml|wsfed|api\/ssf)(?:\/|$)/;
const JSON_CONTENT_TYPE = /^application\/(?:[a-z0-9.+-]+\+)?json\s*(?:;|$)/i;

const oauthErrors = new Set([
  "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_response_type",
  "invalid_scope", "invalid_redirect", "invalid_redirect_uri", "redirect_uri_mismatch", "client_disabled", "server_error", "temporarily_unavailable", "access_denied",
]);

// Ordinary answers to a silent (prompt=none) request, not failures.
const routineOauthErrors = new Set(["login_required", "interaction_required", "consent_required", "account_selection_required"]);

function oauthRedirectError(requestUrl: URL, path: string, response: Response): string | null {
  try {
    const location = response.headers.get("Location");
    const errorUrl = path === "/api/auth/error" ? requestUrl
      : OAUTH_REDIRECT_PATH.test(path) && response.status >= 300 && response.status < 400 && location ? new URL(location, requestUrl) : null;
    if (!errorUrl) return null;
    const code = errorUrl.searchParams.get("error");
    if (code && routineOauthErrors.has(code)) return null;
    if (code && oauthErrors.has(code)) return code;
    return errorUrl.origin === requestUrl.origin && errorUrl.pathname === "/api/auth/error" ? "oauth_error" : null;
  } catch {
    return null;
  }
}

async function recordFailure(env: Env, request: Request, path: string, details: Record<string, unknown>): Promise<void> {
  const client = await consumeBudget(env, `request_failure:ip:${requestClientIp(request)}`, FAILURES_PER_CLIENT, WINDOW_MS);
  if (!client?.allowed) return;
  const global = await consumeBudget(env, "request_failure:global", FAILURES_GLOBAL, WINDOW_MS);
  if (!global?.allowed) return;
  await insertAuditEvent(env, {
    id: crypto.randomUUID(),
    actor_user_id: null,
    target_user_id: null,
    event_type: "system.request.failed",
    outcome: "failure",
    request_path: path,
    event_context: details,
  });
}

async function withTraceId(response: Response, traceId: string, extendJson: boolean): Promise<Response> {
  const headers = new Headers(response.headers);
  headers.set("X-Trace-Id", traceId);
  let body: BodyInit | null = response.body;
  if (extendJson && body && JSON_CONTENT_TYPE.test(headers.get("Content-Type") ?? "")) {
    try {
      const json: unknown = await response.clone().json();
      if (json && typeof json === "object" && !Array.isArray(json)) {
        body = JSON.stringify({ ...json, traceId });
        headers.delete("Content-Length");
        headers.delete("ETag");
        void response.body?.cancel().catch(() => undefined);
      }
    } catch {
      // Preserve the original response if its content could not be parsed.
    }
  }
  return new Response(body, { status: response.status, statusText: response.statusText, headers });
}

export function traceRequest(
  request: Request,
  env: Env,
  execution: ExecutionContext | undefined,
  dispatch: () => Response | Promise<Response>,
): Promise<Response> {
  const state = auditContextForRequest(request);
  return auditRequestContext.run(state, async () => {
    let response: Response;
    try {
      response = await dispatch();
    } catch (error) {
      reportRequestFailure(error);
      response = Response.json({ error: "Internal server error" }, { status: 500 });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    let routePath = path;
    try { routePath = decodeURI(path); } catch { /* keep the literal path */ }
    const protocol = PROTOCOL_PATH.test(routePath);
    const serverError = response.status >= 500;
    const oauthError = oauthRedirectError(url, routePath, response);
    if (serverError || state.failure || oauthError) {
      const cfRay = request.headers.get("cf-ray");
      const details = {
        traceId: state.traceId,
        status: response.status,
        method: request.method,
        ...((routePath === "/api/auth/error" && oauthError ? null : state.failure) ?? (oauthError ? { errorName: "OAuthError", reason: oauthError } : requestFailureDetails(undefined))),
        ...(cfRay ? { cfRay: cfRay.slice(0, 128) } : {}),
      };
      console.error("Worker request failed", { ...details, path, ...(state.failureStack ? { stack: state.failureStack } : {}) });
      const write = recordFailure(env, request, path, details).catch(() => undefined);
      try { execution?.waitUntil(write); } catch { /* the response does not depend on audit storage */ }
    }
    return withTraceId(response, state.traceId, serverError && !protocol);
  });
}
