import { Hono } from "hono";
import { decodeBasicCredentials } from "better-auth/oauth2";
import {
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
} from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { advertisedMetadata, createAuth, oidcIssuer, type AuthInstance } from "./config";
import { auditAuthRequest } from "../audit/auth-middleware";
import { logoutScreenRedirect } from "./logout-pages";
import { userMayUseOidcClient } from "../access/policies";
import { isAppOpeningResume } from "../access/app-opening";
import { insertAuditEvent } from "../audit/store";
import { authorizeAnswerFor, errorKind, errorPageRedirect, isBrowserNavigation } from "../pages/sign-in";
import { afterResponse, reportRequestFailure } from "../audit/request-context";
import { loadOidcSecurityProfile } from "../oauth/advanced-oidc-schema";
import { maybeEncryptTokenResponseIdToken } from "../oauth/id-token-jwe";
import { bindAccessTokenToCertIfConfigured, enforceCertBoundAccessToken, verifyMtlsClientAuth } from "../oauth/mtls";
import { expandOrEnforceParRequest } from "../oauth/par";
import { handleJwtBearerGrantRequest, JWT_BEARER_GRANT } from "../token/jwt-bearer-jag";
import { recordFirstAppAccess } from "../security/first-app-access";
import { CIBA_GRANT } from "../oauth/ciba";
import { DEVICE_CODE_GRANT } from "../oauth/device-flow";
import { TOKEN_EXCHANGE_GRANT } from "../token/grant";
import { recordAppActivity } from "../applications/activity-store";
import { recordDisclosure } from "../applications/disclosures";
import { useSession } from "../security/session-lifetime";

export const authRoutes = new Hono<{ Bindings: Env }>();

const publicPaths = [
  "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/*",
  "/api/auth/.well-known/*", "/api/auth/jwks",
];

// Hono dispatches HEAD through GET. The JWT plugin only accepts GET itself.
authRoutes.on(["GET", "OPTIONS"], publicPaths, async (context, next) => {
  if (context.req.method === "OPTIONS") context.res = context.body(null, 204);
  else if (context.req.path === "/api/auth/jwks" && context.req.method === "HEAD") {
    context.res = await createAuth(context.env).api.getJwks({ asResponse: true });
  } else await next();
  context.header("Access-Control-Allow-Origin", "*");
  context.header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  context.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  // 1.7 derives `none` solely from public dynamic registration or discovery.
  // Our public clients are provisioned by administrators instead.
  if (context.req.method === "GET" && context.res.ok &&
      /\/\.well-known\/(?:openid-configuration|oauth-authorization-server(?:\/api\/auth)?)$/.test(context.req.path)) {
    const metadata = await context.res.json<Record<string, unknown>>();
    const grants = metadata.grant_types_supported;
    const headers = new Headers(context.res.headers);
    headers.delete("Content-Length");
    context.res = Response.json({
      ...metadata,
      token_endpoint_auth_methods_supported: advertisedMetadata.token_endpoint_auth_methods_supported,
      pushed_authorization_request_endpoint: `${oidcIssuer(context.env)}/oauth2/par`,
      tls_client_certificate_bound_access_tokens: true,
      ...(Array.isArray(grants) && { grant_types_supported: [...new Set([...grants, JWT_BEARER_GRANT])] }),
    }, { headers });
  }
});

const spaPaths = new Set(["/api/auth/oauth2/token", "/api/auth/oauth2/userinfo", "/api/auth/oauth2/revoke"]);

async function isPublicClientOrigin(env: Env, origin: string): Promise<boolean> {
  if (!/^https?:\/\//.test(origin)) return false;
  const { results } = await env.DB.prepare(`SELECT redirects.value AS uri FROM "oauthClient" c,
    json_each(CASE WHEN json_valid(c.redirectUris) THEN c.redirectUris ELSE '[]' END) redirects
    WHERE c.disabled = 0 AND c.tokenEndpointAuthMethod = 'none'
      AND typeof(redirects.key) = 'integer' AND redirects.type = 'text'`).all<{ uri: string }>();
  return results.some(({ uri }) => {
    try { return new URL(uri).origin === origin; } catch { return false; }
  });
}

authRoutes.get("/.well-known/openid-configuration", (context) =>
  oauthProviderOpenIdConfigMetadata(createAuth(context.env))(context.req.raw),
);

authRoutes.get("/.well-known/oauth-authorization-server/api/auth", (context) =>
  oauthProviderAuthServerMetadata(createAuth(context.env))(context.req.raw),
);

/**
 * Rebuilding a request drops the Cloudflare edge data (`request.cf`: country,
 * region, city, coordinates), which left passkey sign-ins without a location.
 * Carry it over to the rebuilt request.
 */
export function rebuildRequest(original: Request, url: URL | string, init: RequestInit): Request {
  const next = new Request(url, init);
  const cf = (original as Request & { cf?: unknown }).cf;
  if (cf !== undefined && (next as Request & { cf?: unknown }).cf === undefined) {
    try {
      Object.defineProperty(next, "cf", { value: cf, enumerable: true });
    } catch {
      // A runtime that keeps `cf` read-only already copied it.
    }
  }
  return next;
}

/** Prevent the provider's pre-validation hook from starting an internal authorize. */
export async function stripUntrustedOAuthQuery(request: Request): Promise<Request> {
  const url = new URL(request.url);
  if (["/api/auth/oauth2/authorize", "/api/auth/oauth2/consent", "/api/auth/oauth2/continue"].includes(url.pathname.replace(/\/+$/, ""))) return request;
  url.searchParams.delete("oauth_query");
  if (request.method === "GET" || request.method === "HEAD") return rebuildRequest(request, url, request as unknown as RequestInit);
  const type = (request.headers.get("content-type") ?? "").toLowerCase();
  let body: BodyInit | null = null;
  if (/^application\/([a-z0-9.+-]*\+)?json/.test(type)) {
    const text = await request.clone().text();
    try {
      const value = JSON.parse(text);
      if (value && typeof value === "object" && !Array.isArray(value)) delete value.oauth_query;
      body = JSON.stringify(value);
    } catch { body = text; }
  } else if (type.includes("application/x-www-form-urlencoded")) {
    const params = new URLSearchParams(await request.clone().text());
    params.delete("oauth_query");
    body = params.toString();
  } else if (type.includes("multipart/form-data")) {
    const form = await request.clone().formData();
    form.delete("oauth_query");
    const headers = new Headers(request.headers);
    headers.delete("content-type");
    headers.delete("content-length");
    return rebuildRequest(request, url, { method: request.method, headers, body: form, redirect: request.redirect });
  } else {
    return rebuildRequest(request, url, request as unknown as RequestInit);
  }
  const headers = new Headers(request.headers);
  headers.delete("content-length");
  return rebuildRequest(request, url, { method: request.method, headers, body, redirect: request.redirect });
}

/** Provider defaults: unprefixed refresh tokens stored as unpadded base64url SHA-256. */
export async function enforceRefreshEntitlement(request: Request, env: Env): Promise<Response | null> {
  if (request.method !== "POST" || new URL(request.url).pathname.replace(/\/+$/, "") !== "/api/auth/oauth2/token") return null;
  let userId: string | null = null;
  const rejection = await checkRefreshEntitlement(request, env, (id) => { userId = id; });
  if (rejection && userId !== null) {
    try {
      await insertAuditEvent(env, {
        id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId,
        event_type: "authorization.refresh_denied", outcome: "success",
        request_path: "/api/auth/oauth2/token",
      });
    } catch (error) {
      reportRequestFailure(error, "audit_write_failed");
      return Response.json({ error: "Audit event could not be recorded" }, { status: 503, headers: { "Cache-Control": "no-store" } });
    }
  }
  return rejection;
}

async function checkRefreshEntitlement(request: Request, env: Env, resolvedUser: (id: string) => void): Promise<Response | null> {
  const invalid = () => Response.json({ error: "invalid_grant", error_description: "invalid refresh token" }, { status: 400, headers: { "Cache-Control": "no-store" } });
  try {
    const type = (request.headers.get("content-type") ?? "").toLowerCase();
    let grant: unknown, token: unknown;
    if (type.includes("application/x-www-form-urlencoded")) {
      const params = new URLSearchParams(await request.clone().text());
      if (params.getAll("grant_type").length !== 1) return invalid();
      grant = params.get("grant_type"); token = params.get("refresh_token");
      if (grant === "refresh_token" && params.getAll("refresh_token").length !== 1) return invalid();
    } else if (type.includes("application/json")) {
      const body = await request.clone().json() as Record<string, unknown>;
      grant = body?.grant_type; token = body?.refresh_token;
    } else if (type.includes("multipart/form-data")) {
      const params = await request.clone().formData();
      if (params.getAll("grant_type").length !== 1) return invalid();
      grant = params.get("grant_type"); token = params.get("refresh_token");
      if (grant === "refresh_token" && params.getAll("refresh_token").length !== 1) return invalid();
    } else {
      // Do not let an alternative body encoding bypass this gate.
      return Response.json({ error: "invalid_request" }, { status: 400 });
    }
    if (typeof grant === "string" && grant !== grant.trim()) {
      return Response.json({ error: "invalid_request" }, { status: 400, headers: { "Cache-Control": "no-store" } });
    }
    grant = typeof grant === "string" ? grant.trim() : grant;
    if (grant !== "refresh_token") return null;
    if (typeof token !== "string" || !token || token.length > 8192) return invalid();
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
    const hash = btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const row = await env.DB.prepare('SELECT "userId", "clientId" FROM "oauthRefreshToken" WHERE token = ? LIMIT 1')
      .bind(hash).first<{ userId: string; clientId: string }>();
    if (!row?.userId || !row.clientId) return invalid();
    resolvedUser(row.userId);
    // Refresh has no trustworthy session-bound MFA proof. We deliberately
    // enforce access only; MFA is checked at interactive authorization, not
    // re-proved on rotation (offline access can therefore outlive that proof).
    if (!(await userMayUseOidcClient(env, row.userId, row.clientId, { requireRegistration: true }))) return invalid();
    return null;
  } catch (error) {
    if (!(error instanceof SyntaxError)) reportRequestFailure(error, "oauth_policy_unavailable");
    return invalid(); // Policy or token lookup failure must never permit issuance.
  }
}

/**
 * The provider also accepts POST on the authorization endpoint and then reads
 * the authorization parameters from the form body, while every gate in front
 * of it (application access, location, grant records) reads the query string
 * or the signed `oauth_query`. A body naming one client next to a signed query
 * for another got a code for the first one past the second one's checks. Only
 * GET is a valid authorization request here; consent and continue have their
 * own endpoints.
 */
export function rejectNonGetAuthorize(request: Request): Response | null {
  // A trailing slash reaches the same provider route.
  if (new URL(request.url).pathname.replace(/\/+$/, "") !== "/api/auth/oauth2/authorize" || request.method === "GET") return null;
  return Response.json(
    { error: "invalid_request", error_description: "The authorization endpoint accepts GET only" },
    { status: 405, headers: { Allow: "GET", "Cache-Control": "no-store" } },
  );
}

export function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
}

// RP-initiated logout permits expired ID tokens. Like the provider, verify the
// signature against the published keys (including rotation grace), without HTTP.
async function verifyLogoutHint(auth: AuthInstance, env: Env, hint: string, clientId: string | null) {
  if (hint.length > 16384 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(hint)) return null;
  const [header, payload, signature] = hint.split(".");
  const decode = (part: string) => JSON.parse(new TextDecoder().decode(decodeBase64Url(part))) as Record<string, unknown>;
  const { kid, alg, typ, crit } = decode(header);
  if (typeof kid !== "string" || !kid || (alg !== "ES256" && alg !== "RS256") || crit !== undefined ||
      (typ !== undefined && typ !== "JWT")) return null;
  const { keys } = await auth.api.getJwks();
  const jwk = keys.find((key) => key.kid === kid && key.alg === alg);
  if (!jwk) return null;
  const algorithm = alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" }
    : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("jwk", jwk, algorithm, false, ["verify"]);
  if (!await crypto.subtle.verify(algorithm, key, decodeBase64Url(signature), new TextEncoder().encode(`${header}.${payload}`))) return null;
  const { iss, aud, azp, sid, sub, events } = decode(payload);
  const audiences = Array.isArray(aud) ? aud : [aud];
  const rp = clientId ?? azp ?? (audiences.length === 1 ? audiences[0] : null);
  if (iss !== oidcIssuer(env) || typeof rp !== "string" || !rp || !audiences.includes(rp) ||
      (azp !== undefined && azp !== rp) || events !== undefined || typeof sid !== "string" || !sid || typeof sub !== "string" || !sub) return null;
  return { clientId: rp, sid, sub };
}

async function hintedLogout(request: Request, env: Env): Promise<Response | null> {
  const params = new URL(request.url).searchParams;
  const headers = new Headers({ "Cache-Control": "no-store" });
  const invalid = () => Response.json({ error: "invalid_request" }, { status: 400, headers });
  if (request.method === "POST") {
    const type = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (type === "application/x-www-form-urlencoded") {
      new URLSearchParams(await request.clone().text()).forEach((value, key) => params.append(key, value));
    } else if (type === "application/json") {
      const body = await request.clone().json<Record<string, unknown>>().catch(() => null);
      if (!body || typeof body !== "object" || Array.isArray(body)) return invalid();
      for (const [key, value] of Object.entries(body)) {
        if (typeof value !== "string") return invalid();
        params.append(key, value);
      }
    }
  }
  const hint = params.get("id_token_hint");
  if (hint === null) return null; // Keep the provider's signed browser confirmation flow.
  if (["id_token_hint", "client_id", "post_logout_redirect_uri", "state"].some((name) => params.getAll(name).length > 1)) return invalid();
  const auth = createAuth(env);
  const verified = await verifyLogoutHint(auth, env, hint, params.get("client_id")).catch(() => null);
  if (!verified) return Response.json({ error: "invalid_token" }, { status: 401, headers });
  const client = await env.DB.prepare(`SELECT postLogoutRedirectUris FROM "oauthClient"
    WHERE clientId = ? AND disabled = 0 AND enableEndSession = 1`).bind(verified.clientId).first<{ postLogoutRedirectUris: string | null }>();
  if (!client) return Response.json({ error: "invalid_client" }, { status: 401, headers });
  const redirect = params.get("post_logout_redirect_uri");
  const target = new URL("/logged-out", env.AUTH_BASE_URL);
  if (redirect !== null) {
    const registered: unknown = JSON.parse(client.postLogoutRedirectUris ?? "[]");
    if (!Array.isArray(registered) || !registered.includes(redirect)) return invalid();
    target.href = redirect;
    const state = params.get("state");
    if (state !== null) target.searchParams.set("state", state);
  }
  const session = await env.DB.prepare('SELECT token, userId FROM "session" WHERE id = ?')
    .bind(verified.sid).first<{ token: string; userId: string }>();
  if (session) {
    if (session.userId !== verified.sub) return invalid();
    const result = await auth.api.endHintedSession({ headers: request.headers, body: { token: session.token }, asResponse: true });
    if (!result.ok) return result;
    for (const cookie of result.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
  }
  headers.set("Location", target.href);
  return new Response(null, { status: request.method === "POST" ? 303 : 302, headers });
}

// The provider ends a request it cannot answer on its own English error page.
// A person gets ours instead; a program keeps the provider's answer.
authRoutes.get("/api/auth/error", async (context, next) => {
  if (!isBrowserNavigation(context.req.raw)) return next();
  return errorPageRedirect(context.env, errorKind(new URL(context.req.url).searchParams.get("error")));
});

async function readOAuthRequestFields(request: Request): Promise<Record<string, unknown>> {
  const type = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  const fields: Record<string, unknown> = Object.create(null);
  try {
    if (type === "application/x-www-form-urlencoded") {
      new URLSearchParams(await request.clone().text()).forEach((value, key) => { fields[key] = value; });
    } else if (type === "application/json") {
      const body = await request.clone().json();
      if (body && typeof body === "object" && !Array.isArray(body)) return body as Record<string, unknown>;
    } else if (type === "multipart/form-data") {
      (await request.clone().formData()).forEach((value, key) => { fields[key] = value; });
    }
  } catch {
    // The provider handles invalid request bodies.
  }
  return fields;
}

function jwtPayload(token: unknown): Record<string, unknown> | null {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1])));
  } catch {
    return null;
  }
}

const userTokenGrants = new Set<unknown>(["authorization_code", DEVICE_CODE_GRANT, CIBA_GRANT, TOKEN_EXCHANGE_GRANT]);

async function recordTokenAccess(env: Env, response: Response, startedAt: number, path: string): Promise<void> {
  try {
    const { access_token: token } = await response.clone().json<Record<string, unknown>>();
    if (typeof token !== "string") return;
    const owner = await tokenOwner(env, token);
    if (typeof owner?.userId !== "string" || typeof owner.clientId !== "string") return;
    await recordFirstAppAccess(env, { userId: owner.userId, protocol: "oidc", binding: owner.clientId, path, startedAt, serverRequest: true });
  } catch (error) {
    console.error("OAuth access activity could not be recorded", error instanceof Error ? error.name : "UnknownError");
  }
}

async function tokenOwner(env: Env, token: string, introspect = false) {
  const claims = jwtPayload(token);
  if (typeof claims?.sub === "string" && typeof claims.client_id === "string") {
    return { userId: claims.sub, clientId: claims.client_id };
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  const hash = btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const access = await env.DB.prepare('SELECT userId, clientId FROM "oauthAccessToken" WHERE token = ?').bind(hash)
    .first<{ userId: string | null; clientId: string }>();
  return access ?? (introspect ? await env.DB.prepare('SELECT userId, clientId FROM "oauthRefreshToken" WHERE token = ?').bind(hash)
    .first<{ userId: string | null; clientId: string }>() : null);
}

function observeTokenResponse(env: Env, response: Response, grant: unknown, at: number): void {
  if (!/^application\/json\b/i.test(response.headers.get("Content-Type") ?? "")) return;
  let copy: Response;
  try { copy = response.clone(); } catch { return; }
  void afterResponse(async () => {
    const { access_token: token, id_token: idToken } = await copy.json<Record<string, unknown>>();
    if (typeof token !== "string") return;
    const owner = await tokenOwner(env, token);
    if (!owner?.userId) return;
    const subject = `oidc:${owner.clientId}`;
    const userId = owner.userId;
    if (typeof grant === "string" && (userTokenGrants.has(grant) || grant === JWT_BEARER_GRANT)) {
      recordAppActivity(env, { subject, userId, kind: "issuance", method: grant, serverRequest: true });
    }
    const access = jwtPayload(token);
    const identity = jwtPayload(idToken);
    await Promise.all([
      ...(access ? [recordDisclosure(env, { subject, userId, channel: "access_token" }, access, at)] : []),
      ...(identity ? [recordDisclosure(env, { subject, userId, channel: "id_token" }, identity, at)] : []),
    ]);
  });
}

function observeOidcLookup(env: Env, response: Response, token: string, channel: "userinfo" | "introspection", recipient?: string) {
  if (!response.ok || !/^application\/json\b/i.test(response.headers.get("Content-Type") ?? "")) return;
  let copy: Response;
  try { copy = response.clone(); } catch { return; }
  const at = Date.now();
  void afterResponse(async () => {
    const fields = await copy.json<Record<string, unknown>>();
    if (channel === "introspection" && fields.active !== true) return;
    const owner = await tokenOwner(env, token, channel === "introspection");
    if (!owner?.userId) return;
    if (channel === "introspection") delete fields.active;
    await recordDisclosure(env, { subject: `oidc:${recipient ?? owner.clientId}`, userId: owner.userId, channel }, fields, at);
  });
}

async function secureTokenResponse(request: Request, env: Env, fields: Record<string, unknown>, response: Response) {
  if (!response.ok || !/^application\/json\b/i.test(response.headers.get("Content-Type") ?? "")) return response;
  const body = await response.clone().json<Record<string, unknown>>();
  const authorization = request.headers.get("Authorization");
  // The provider has already authenticated these credentials. For grants
  // that infer the client, use the client ID in the issued access token.
  const assertion = jwtPayload(fields.client_assertion);
  const clientId = jwtPayload(body.access_token)?.client_id ?? (authorization && /^Basic\s/i.test(authorization)
    ? decodeBasicCredentials(authorization).clientId
    : fields.client_id ?? assertion?.sub ?? assertion?.iss);
  if (typeof clientId !== "string" || !clientId) return response;
  const profile = await loadOidcSecurityProfile(env, clientId).catch((error: unknown) => {
    if (error instanceof Error && /no such table: oauth_client_security_profiles\b/i.test(error.message)) return null;
    throw error;
  });
  if (!profile) return response;

  const cert = await verifyMtlsClientAuth(request, env, clientId, profile);
  if (!cert.ok) return Response.json({ error: "invalid_client" }, { status: 401, headers: { "Cache-Control": "no-store" } });
  if (profile.certificate_bound_access_tokens === 1) {
    const expiresAt = typeof body.expires_at === "number" ? new Date(body.expires_at * 1000)
      : typeof body.expires_in === "number" ? new Date(Date.now() + body.expires_in * 1000) : undefined;
    const binding = await bindAccessTokenToCertIfConfigured(
      env, clientId, typeof body.access_token === "string" ? body.access_token : "", cert.thumbprint, expiresAt,
    );
    if (!binding.ok) return binding.response;
  }
  return maybeEncryptTokenResponseIdToken(response, clientId, env);
}

export async function authProtocolResponse(request: Request, env: Env, path: string): Promise<Response> {
  if (path === "/api/auth/oauth2/authorize" && request.method === "GET") {
    if (!isAppOpeningResume(request)) {
      const expanded = await expandOrEnforceParRequest(request, env).catch((error: unknown) => {
        if (!(error instanceof Error) || !/no such table: (oauth_par_requests|oauth_client_security_profiles)\b/i.test(error.message)) throw error;
        return new URL(request.url).searchParams.has("request_uri")
          ? Response.json({ error: "invalid_request_uri" }, { status: 400, headers: { "Cache-Control": "no-store" } })
          : request;
      });
      if (expanded instanceof Response) return expanded;
      request = expanded;
    }
    // Both authorize URLs go through here. A pushed request can carry its own prompt value.
    if (request.headers.get("sec-fetch-user") === "?1" && request.headers.get("sec-fetch-mode") === "navigate" &&
        request.headers.get("sec-fetch-dest") === "document" && request.headers.has("cookie") &&
        !new URL(request.url).searchParams.getAll("prompt").some((prompt) => prompt.split(" ").includes("none"))) {
      const acting = await createAuth(env).api.getSession({ headers: request.headers });
      const refusal = acting && await useSession(env, request, acting);
      if (refusal) return refusal;
    }
  }
  if (path === "/api/auth/oauth2/userinfo") {
    const authorization = request.headers.get("Authorization")?.trim() ?? "";
    const headerToken = /^(?:Bearer|DPoP)\s+(\S+)$/i.exec(authorization)?.[1];
    const token = headerToken ?? (request.method === "POST" ? (await readOAuthRequestFields(request)).access_token : undefined);
    if (typeof token === "string" && token) {
      const result = await enforceCertBoundAccessToken(request, env, token).catch((error: unknown) => {
        if (error instanceof Error && /no such table: oauth_token_cert_bindings\b/i.test(error.message)) return { ok: true } as const;
        throw error;
      });
      if (!result.ok) return result.response;
      const response = await auditAuthRequest(await stripUntrustedOAuthQuery(request), env);
      observeOidcLookup(env, response, token, "userinfo");
      return response;
    }
  }
  if (path === "/api/auth/oauth2/token" && request.method === "POST") {
    const startedAt = Date.now();
    const fields = await readOAuthRequestFields(request);
    const response = fields.grant_type === JWT_BEARER_GRANT
      ? await handleJwtBearerGrantRequest(request, env)
      : await enforceRefreshEntitlement(request, env) ?? await auditAuthRequest(await stripUntrustedOAuthQuery(request), env);
    const secured = await secureTokenResponse(request, env, fields, response);
    if (secured.ok && userTokenGrants.has(fields.grant_type)) await recordTokenAccess(env, response, startedAt, path);
    // The delivered claim set is the JSON response before transport encryption wraps the ID token.
    if (secured.ok && response.ok) observeTokenResponse(env, response, fields.grant_type, startedAt);
    return secured;
  }
  if (path === "/api/auth/oauth2/introspect" && request.method === "POST") {
    const fields = await readOAuthRequestFields(request);
    const response = await auditAuthRequest(await stripUntrustedOAuthQuery(request), env);
    const authorization = request.headers.get("Authorization");
    if (response.ok && typeof fields.token === "string") {
      try {
        const recipient = authorization && /^Basic\s/i.test(authorization)
          ? decodeBasicCredentials(authorization).clientId : fields.client_id ?? jwtPayload(fields.client_assertion)?.sub;
        if (typeof recipient === "string") observeOidcLookup(env, response, fields.token.replace(/^(?:Bearer|DPoP)\s+/i, ""), "introspection", recipient);
      } catch { /* Observational only. */ }
    }
    return response;
  }
  const response = await auditAuthRequest(await stripUntrustedOAuthQuery(request), env);
  return path === "/api/auth/oauth2/revoke" && request.method === "POST" ? revocationAnswer(response) : response;
}

/** What the provider says of a token it does not hold; the client was already let in by then. */
const goneTokens = new Set<unknown>(["token not found", "Invalid access token", "opaque access token not found", "refresh token revoked"]);

/** A token that is no longer there is what the app asked for: 200, not an error (RFC 7009, 2.2). Apps that sign out late would fail on it. */
async function revocationAnswer(response: Response): Promise<Response> {
  if (response.status !== 400) return response;
  const body = await response.clone().json<{ error?: unknown; error_description?: unknown }>().catch(() => null);
  return body?.error === "invalid_request" && goneTokens.has(body.error_description)
    ? Response.json(null, { headers: { "Cache-Control": "no-store" } }) : response;
}

authRoutes.all("/api/auth/*", async (context) => {
  let request = context.req.raw;
  const notGet = rejectNonGetAuthorize(request);
  if (notGet) return notGet;
  const path = context.req.path.replace(/\/+$/, "");
  if (path === "/api/auth/oauth2/end-session" && ["GET", "POST"].includes(request.method)) {
    const logout = await hintedLogout(request, context.env);
    if (logout) return logout;
  }
  // Better Auth prioritizes browser sessions over initial access tokens.
  // Registration is operator-token only, even in an authenticated browser.
  const tokenRegistration = path === "/api/auth/oauth2/register" && request.method === "POST" &&
    /^Bearer /i.test(request.headers.get("authorization") ?? "");
  const origin = request.headers.get("origin");
  const spa = spaPaths.has(path) && origin && origin !== new URL(context.env.AUTH_BASE_URL).origin &&
    await isPublicClientOrigin(context.env, origin);
  if ((tokenRegistration || spa) && request.headers.has("cookie")) {
    const headers = new Headers(request.headers);
    headers.delete("cookie");
    request = rebuildRequest(request, request.url, { method: request.method, headers, body: request.body, redirect: request.redirect });
  }
  if (spa && request.method === "OPTIONS") context.res = context.body(null, 204);
  else {
    const response = await authProtocolResponse(request, context.env, path);
    context.res = path === "/api/auth/oauth2/authorize"
      ? await authorizeAnswerFor(request, context.env, response)
      : await logoutScreenRedirect(request, context.env, response);
  }
  if (spaPaths.has(path)) context.header("Vary", "Origin", { append: true });
  if (spa && origin) {
    context.header("Access-Control-Allow-Origin", origin);
    context.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    context.header("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP");
  }
});
