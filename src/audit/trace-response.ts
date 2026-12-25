import type { Env } from "../env";
import { consumeBudget, requestClientIp } from "../security/rate-budget";
import { auditContextForRequest, auditRequestContext, reportRequestFailure, requestFailureDetails } from "./request-context";
import { insertAuditEvent } from "./store";
import { startsSignIn } from "../security/unidentified-client";

const WINDOW_MS = 60_000;
const HOUR_MS = 60 * WINDOW_MS;
const FAILURES_PER_CLIENT = 5;
// Anyone can open a broken address, few can break the server: refused requests
// have a budget of their own, so they can neither hide a server failure nor
// fill the log.
const SERVER_FAILURES_GLOBAL = 100;
const REFUSALS_GLOBAL_PER_HOUR = 300;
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
    // On the way to our own error page: that request is recorded, and its code is the one shown.
    if (path !== "/api/auth/error" && errorUrl.origin === requestUrl.origin && errorUrl.pathname === "/api/auth/error") return null;
    const code = errorUrl.searchParams.get("error");
    if (code && routineOauthErrors.has(code)) return null;
    if (code && oauthErrors.has(code)) return code;
    return errorUrl.origin === requestUrl.origin && errorUrl.pathname === "/api/auth/error" ? "oauth_error" : null;
  } catch {
    return null;
  }
}

/** The route's shape: an invitation token is a credential, and a breach prefix is part of a password's hash. */
export function recordedPath(path: string): string {
  return path.split("/").map((segment, index, all) => {
    if (all[index - 1] === "invitations" && segment !== "by-id") return ":token";
    if (all[index - 1] === "breach-range") return ":prefix";
    // Any other long opaque value may be one too. Ids in UUID form name a record only.
    const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(segment);
    return segment.length >= 24 && /\d/.test(segment) && !uuid ? ":value" : segment;
  }).join("/").slice(0, 256);
}

/** One IPv6 customer has a whole /64 to choose addresses from: count it as one client. */
export function clientNetwork(ip: string): string {
  if (!ip.includes(":")) return ip;
  if (/^::ffff:[\d.]+$/i.test(ip)) return ip.slice(7);
  const [head, tail] = ip.toLowerCase().split("%")[0]!.split("::");
  const start = head ? head.split(":") : [];
  const end = tail ? tail.split(":") : [];
  const words = tail === undefined ? start : [...start, ...Array(Math.max(0, 8 - start.length - end.length)).fill("0"), ...end];
  return `${words.slice(0, 4).map((word) => word.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

async function recordFailure(env: Env, request: Request, path: string, details: Record<string, unknown>): Promise<void> {
  const kind = Number(details.status) >= 500 || details.reason === "page_server_error" ? "server" : "refused";
  const client = await consumeBudget(env, `request_failure:${kind}:${clientNetwork(requestClientIp(request))}`, FAILURES_PER_CLIENT, WINDOW_MS);
  if (!client?.allowed) return;
  const global = kind === "server"
    ? await consumeBudget(env, "request_failure:server", SERVER_FAILURES_GLOBAL, WINDOW_MS)
    : await consumeBudget(env, "request_failure:refused", REFUSALS_GLOBAL_PER_HOUR, HOUR_MS);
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
  state.beforeSession = startsSignIn(request.method, new URL(request.url).pathname, request.headers.get("cookie"));
  if (execution) state.waitUntil = (work) => execution.waitUntil(work);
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
      const shape = recordedPath(path);
      console.error("Worker request failed", { ...details, path: shape, ...(state.failureStack ? { stack: state.failureStack } : {}) });
      const write = recordFailure(env, request, shape, details).catch(() => undefined);
      try { execution?.waitUntil(write); } catch { /* the response does not depend on audit storage */ }
    }
    return withTraceId(response, state.traceId, serverError && !protocol);
  });
}
