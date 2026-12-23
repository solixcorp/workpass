import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { Hono } from "hono";
import { hasEnabledOidcApplication } from "../access/policies";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { loadOidcSecurityProfile, type OidcSecurityProfile } from "./advanced-oidc-schema";
import { authenticateClientSecret, clientAllowsGrant, loadRegisteredClient, readClientCredentials } from "./client-registry";
import { ID_TOKEN_JWE_ALG, ID_TOKEN_JWE_ENC, importIdTokenEncryptionKey, type EncryptionJwk } from "./id-token-jwe";
import { CERT_THUMBPRINT_PATTERN, verifyMtlsClientAuth } from "./mtls";

export const parRoutes = new Hono<{ Bindings: Env }>();
export const oidcSecurityProfileAdminRoutes = new Hono<{ Bindings: Env }>();

const PAR_TTL_SECONDS = 60;
const PAR_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
const NO_STORE = { "Cache-Control": "no-store" };

function oauthError(error: string, description?: string, status = 400, basic = false): Response {
  const headers = new Headers(NO_STORE);
  if (basic) headers.set("WWW-Authenticate", 'Basic realm="oauth2"');
  return Response.json({ error, ...(description ? { error_description: description } : {}) }, { status, headers });
}

parRoutes.post("/api/auth/oauth2/par", async (context) => {
  const { env } = context;
  const request = context.req.raw;
  const type = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") return oauthError("invalid_request", "Expected a form-encoded request");

  const params = new URLSearchParams(await request.text());
  if (params.has("request_uri") || params.has("request") || params.has("oauth_query") ||
      params.has("client_assertion") || params.has("client_assertion_type")) return oauthError("invalid_request");
  const form = Object.create(null) as Record<string, string>;
  let repeated = false;
  params.forEach((value, name) => {
    if (Object.hasOwn(form, name) && name !== "resource") repeated = true;
    form[name] = value;
  });
  if (repeated) return oauthError("invalid_request", "Duplicate parameter");

  const authorization = request.headers.get("authorization");
  const basic = /^Basic\s+/i.test(authorization ?? "");
  const invalidClient = () => oauthError("invalid_client", undefined, 401, basic);
  if (authorization && (!basic || params.has("client_secret"))) return invalidClient();
  const credentials = readClientCredentials(authorization?.replace(/^Basic\s+/i, "Basic "), form);
  const { clientId } = credentials;
  if (!clientId || clientId.length > 200 || (params.has("client_id") && params.get("client_id") !== clientId)) return invalidClient();

  const client = await loadRegisteredClient(env, clientId);
  if (!client) return invalidClient();
  const profile = await loadOidcSecurityProfile(env, clientId);
  const mtls = await verifyMtlsClientAuth(request, env, clientId, profile);
  const publicClient = client.tokenEndpointAuthMethod === "none";
  if (profile && profile.mtls_auth_method !== "none") {
    if (authorization || params.has("client_secret") || !mtls.ok) return invalidClient();
  } else if (publicClient ? authorization !== null || params.has("client_secret") : !await authenticateClientSecret(client, credentials)) {
    return invalidClient();
  }

  const registration = await env.DB.prepare('SELECT redirectUris, requirePKCE FROM "oauthClient" WHERE clientId = ? AND disabled = 0')
    .bind(clientId).first<{ redirectUris: string | null; requirePKCE: number | null }>();
  if (!registration || !clientAllowsGrant(client.grantTypes, "authorization_code") || !await hasEnabledOidcApplication(env, clientId)) {
    return oauthError("unauthorized_client");
  }
  if (params.get("response_type") !== "code") return oauthError("unsupported_response_type");
  const redirect = params.get("redirect_uri");
  let registeredUris: unknown;
  try { registeredUris = JSON.parse(registration.redirectUris ?? "[]"); } catch { registeredUris = []; }
  if (!redirect || !Array.isArray(registeredUris) || !registeredUris.includes(redirect)) {
    return oauthError("invalid_request", "redirect_uri must match a registered URI");
  }
  const registeredScopes = client.scopes;
  const scopes = params.get("scope")?.split(" ").filter(Boolean) ?? registeredScopes ?? [];
  if (registeredScopes && scopes.some((scope) => !registeredScopes.includes(scope))) return oauthError("invalid_scope");
  const pkceRequired = publicClient || registration.requirePKCE !== 0 ||
    (scopes.includes("offline_access") && !(scopes.includes("openid") && params.get("nonce")));
  if (pkceRequired || params.has("code_challenge") || params.has("code_challenge_method")) {
    if (params.get("code_challenge_method") !== "S256" || !CERT_THUMBPRINT_PATTERN.test(params.get("code_challenge") ?? "")) {
      return oauthError("invalid_request", "A valid S256 PKCE challenge is required");
    }
  }

  params.set("client_id", clientId);
  params.delete("client_secret");
  const entries: [string, string][] = [];
  params.forEach((value, name) => entries.push([name, value]));
  const now = new Date();
  const requestUri = PAR_URI_PREFIX + isoBase64URL.fromBuffer(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare(`INSERT INTO oauth_par_requests (request_uri, client_id, params_json, cert_thumbprint, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(requestUri, clientId, JSON.stringify(entries), mtls.ok ? mtls.thumbprint : null,
      now.toISOString(), new Date(now.getTime() + PAR_TTL_SECONDS * 1000).toISOString()).run();
  return context.json({ request_uri: requestUri, expires_in: PAR_TTL_SECONDS }, 201, NO_STORE);
});

export async function expandOrEnforceParRequest(request: Request, env: Env): Promise<Request | Response> {
  const url = new URL(request.url);
  if (request.method !== "GET" || url.pathname.replace(/\/+$/, "") !== "/api/auth/oauth2/authorize") return request;
  const { searchParams } = url;
  const clientId = searchParams.get("client_id");
  if (!searchParams.has("request_uri")) {
    if (searchParams.getAll("client_id").length > 1) return oauthError("invalid_request");
    if (clientId && (await loadOidcSecurityProfile(env, clientId))?.require_par === 1) {
      return oauthError("invalid_request", "Pushed authorization request is required");
    }
    return request;
  }

  const invalidUri = () => oauthError("invalid_request_uri");
  const requestUri = searchParams.get("request_uri")!;
  if (!clientId || searchParams.getAll("client_id").length !== 1 || searchParams.getAll("request_uri").length !== 1 ||
      !requestUri.startsWith(PAR_URI_PREFIX) || !CERT_THUMBPRINT_PATTERN.test(requestUri.slice(PAR_URI_PREFIX.length))) return invalidUri();
  const now = new Date().toISOString();
  const row = await env.DB.prepare(`UPDATE oauth_par_requests SET consumed_at = ?
    WHERE request_uri = ? AND client_id = ? AND consumed_at IS NULL AND expires_at > ? RETURNING params_json`)
    .bind(now, requestUri, clientId, now).first<{ params_json: string }>();
  if (!row) return invalidUri();

  url.search = new URLSearchParams(JSON.parse(row.params_json)).toString();
  const expanded = new Request(url, request);
  if (request.cf !== undefined && expanded.cf === undefined) {
    Object.defineProperty(expanded, "cf", { value: request.cf, enumerable: true });
  }
  return expanded;
}

const PROFILE_PATH = "/oauth-client-security/:clientId";
oidcSecurityProfileAdminRoutes.use(PROFILE_PATH, async (context, next) => {
  context.header("Cache-Control", "no-store");
  const administrator = await requireAdministrator(context);
  if (administrator instanceof Response) return administrator;
  if (!await loadRegisteredClient(context.env, context.req.param("clientId")!)) return context.json({ error: "not_found" }, 404);
  await next();
});

function defaultProfile(clientId: string) {
  return {
    client_id: clientId, require_par: 0, mtls_auth_method: "none", mtls_subject_dn: null, mtls_cert_thumbprint_s256: null,
    certificate_bound_access_tokens: 0, id_token_encrypted_response_alg: null, id_token_encrypted_response_enc: null,
    id_token_encryption_jwk: null, updated_at: null,
  };
}

function presentProfile(profile: OidcSecurityProfile | ReturnType<typeof defaultProfile>) {
  return {
    ...profile,
    require_par: profile.require_par === 1,
    certificate_bound_access_tokens: profile.certificate_bound_access_tokens === 1,
    id_token_encryption_jwk: profile.id_token_encryption_jwk ? JSON.parse(profile.id_token_encryption_jwk) : null,
  };
}

oidcSecurityProfileAdminRoutes.get(PROFILE_PATH, async (context) => {
  const clientId = context.req.param("clientId");
  const profile = await loadOidcSecurityProfile(context.env, clientId);
  return context.json({ profile: presentProfile(profile ?? defaultProfile(clientId)) });
});

oidcSecurityProfileAdminRoutes.put(PROFILE_PATH, async (context) => {
  const clientId = context.req.param("clientId");
  const input = await context.req.json<Record<string, unknown>>().catch(() => null);
  if (!input || typeof input !== "object" || Array.isArray(input)) return oauthError("invalid_request");
  const {
    require_par = false, certificate_bound_access_tokens = false, mtls_auth_method = "none",
    mtls_subject_dn = null, mtls_cert_thumbprint_s256 = null, id_token_encryption_jwk = null,
    id_token_encrypted_response_alg = null, id_token_encrypted_response_enc = null,
  } = input;
  if (typeof require_par !== "boolean" || typeof certificate_bound_access_tokens !== "boolean" ||
      (mtls_auth_method !== "none" && mtls_auth_method !== "tls_client_auth" && mtls_auth_method !== "self_signed_tls_client_auth")) {
    return oauthError("invalid_request", "Invalid security profile settings");
  }
  if (mtls_auth_method === "tls_client_auth" ?
      typeof mtls_subject_dn !== "string" || !mtls_subject_dn.trim() || mtls_subject_dn.length > 4096 : mtls_subject_dn !== null) {
    return oauthError("invalid_request", "Subject DN is required for tls_client_auth");
  }
  if (mtls_auth_method === "self_signed_tls_client_auth" ?
      typeof mtls_cert_thumbprint_s256 !== "string" || !CERT_THUMBPRINT_PATTERN.test(mtls_cert_thumbprint_s256) : mtls_cert_thumbprint_s256 !== null) {
    return oauthError("invalid_request", "An SHA-256 certificate thumbprint is required for self_signed_tls_client_auth");
  }
  if (id_token_encrypted_response_alg !== null || id_token_encrypted_response_enc !== null || id_token_encryption_jwk !== null) {
    if (id_token_encrypted_response_alg !== ID_TOKEN_JWE_ALG || id_token_encrypted_response_enc !== ID_TOKEN_JWE_ENC ||
        !id_token_encryption_jwk || typeof id_token_encryption_jwk !== "object") return oauthError("invalid_request", "Invalid ID token encryption settings");
    try { await importIdTokenEncryptionKey(id_token_encryption_jwk as EncryptionJwk); }
    catch { return oauthError("invalid_request", "Invalid ID token encryption key"); }
  }

  const profile = await context.env.DB.prepare(`INSERT INTO oauth_client_security_profiles (
      client_id, require_par, mtls_auth_method, mtls_subject_dn, mtls_cert_thumbprint_s256, certificate_bound_access_tokens,
      id_token_encrypted_response_alg, id_token_encrypted_response_enc, id_token_encryption_jwk, updated_at
    ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM "oauthClient" WHERE clientId = ?
    ON CONFLICT(client_id) DO UPDATE SET require_par = excluded.require_par, mtls_auth_method = excluded.mtls_auth_method,
      mtls_subject_dn = excluded.mtls_subject_dn, mtls_cert_thumbprint_s256 = excluded.mtls_cert_thumbprint_s256,
      certificate_bound_access_tokens = excluded.certificate_bound_access_tokens,
      id_token_encrypted_response_alg = excluded.id_token_encrypted_response_alg,
      id_token_encrypted_response_enc = excluded.id_token_encrypted_response_enc,
      id_token_encryption_jwk = excluded.id_token_encryption_jwk, updated_at = excluded.updated_at RETURNING *`)
    .bind(clientId, Number(require_par), mtls_auth_method, mtls_subject_dn, mtls_cert_thumbprint_s256, Number(certificate_bound_access_tokens),
      id_token_encrypted_response_alg, id_token_encrypted_response_enc, id_token_encryption_jwk && JSON.stringify(id_token_encryption_jwk),
      new Date().toISOString(), clientId).first<OidcSecurityProfile>();
  return profile ? context.json({ profile: presentProfile(profile) }) : context.json({ error: "not_found" }, 404);
});
