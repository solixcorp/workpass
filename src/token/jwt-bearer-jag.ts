import { decodeBasicCredentials } from "better-auth/oauth2";
import { Hono, type Context, type Handler } from "hono";
import { recordFirstAppAccess } from "../security/first-app-access";
import { userMayUseOidcClient } from "../access/policies";
import { insertAuditEvent } from "../audit/store";
import { noteAuditClient } from "../audit/request-context";
import { oidcIssuer } from "../auth/config";
import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { authenticateClientSecret, loadRegisteredClient, type ClientCredentials } from "../oauth/client-registry";
import { requireAdministrator } from "../security/authorization";
import { userIsActive } from "../security/issuance-guard";
import { ACCESS_TOKEN_TYPE } from "./exchange-authorization";
import { disclose } from "../applications/disclosures";
import { recordAppActivity } from "../applications/activity-store";

export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";

const TOKEN_PATH = "/api/oauth2/jwt-bearer/token";
const JWKS_PATH = "/api/oauth2/jwt-bearer/jwks";
const GRANTS_PATH = "/cross-app-grants";
const CLOCK_SKEW = 30;
const DEFAULT_TTL = 900;
const MAX_TTL = 43_200;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const TOKEN_HEADERS = { "Cache-Control": "no-store", Pragma: "no-cache" };
const DISABLED_APP = "SELECT 1 FROM applications WHERE protocol = 'oidc' AND binding = ? AND enabled != 1";
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

interface TrustGrant {
  id: string;
  name: string;
  client_id: string;
  issuer: string;
  allowed_subject: string | null;
  public_key_jwk: string;
  allowed_resources: string;
  allowed_scopes: string;
  allow_user_delegation: number;
  ttl_seconds: number;
  enabled: number;
  created_at: string;
  updated_at: string;
}

interface SigningKey {
  kid: string;
  public_jwk: string;
  private_jwk_sealed: string;
}

export async function ensureJwtBearerSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS jwt_bearer_trust_grants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, client_id TEXT NOT NULL, issuer TEXT NOT NULL,
    allowed_subject TEXT, public_key_jwk TEXT NOT NULL, allowed_resources TEXT NOT NULL DEFAULT '[]',
    allowed_scopes TEXT NOT NULL DEFAULT '[]', allow_user_delegation INTEGER NOT NULL DEFAULT 0,
    ttl_seconds INTEGER NOT NULL DEFAULT 900, enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS jwt_bearer_grants_issuer_idx
    ON jwt_bearer_trust_grants (issuer, client_id) WHERE enabled = 1`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS jwt_bearer_jti_cache (
    issuer TEXT NOT NULL, jti TEXT NOT NULL, expires_at TEXT NOT NULL, PRIMARY KEY (issuer, jti)
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS jwt_bearer_jti_expiry_idx
    ON jwt_bearer_jti_cache (expires_at)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS jwt_bearer_signing_key (
    id TEXT PRIMARY KEY, kid TEXT NOT NULL, private_jwk_sealed TEXT NOT NULL,
    public_jwk TEXT NOT NULL, created_at TEXT NOT NULL
  )`).run();
}

export async function cleanupJwtBearerReplay(env: Env, now = new Date()): Promise<void> {
  await env.DB.prepare("DELETE FROM jwt_bearer_jti_cache WHERE expires_at <= ?").bind(now.toISOString()).run();
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64url(value: string) {
  if (!BASE64URL.test(value)) throw new Error("Malformed JWT segment");
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected an object");
  return value as Record<string, unknown>;
}

function nonempty(value: unknown, limit = 2048): value is string {
  return typeof value === "string" && value.length <= limit && value.trim().length > 0;
}

function strings(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 100 || !value.every((item) => nonempty(item))) {
    throw new Error("Expected a list of strings");
  }
  return [...new Set(value)];
}

async function importVerificationKey(value: unknown, algorithm: unknown): Promise<CryptoKey> {
  const jwk = object(value);
  if (jwk.alg !== algorithm || ["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some((field) => Object.hasOwn(jwk, field))) {
    throw new Error("Expected a public JWK with a matching alg");
  }
  if (algorithm === "ES256" && jwk.kty === "EC" && jwk.crv === "P-256") {
    return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }
  if (algorithm === "RS256" && jwk.kty === "RSA") {
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if ("modulusLength" in key.algorithm && Number(key.algorithm.modulusLength) >= 2048) return key;
  }
  throw new Error("Expected an ES256 or RS256 verification key");
}

function readAssertion(assertion: string, env: Env) {
  const [encodedHeader, encodedClaims, encodedSignature, ...extra] = assertion.split(".");
  if (!encodedHeader || !encodedClaims || !encodedSignature || extra.length) throw new Error("Malformed JWT");
  const header = object(JSON.parse(decoder.decode(decodeBase64url(encodedHeader))));
  if ((header.alg !== "ES256" && header.alg !== "RS256") || "crit" in header || "b64" in header) {
    throw new Error("Unsupported JWT header");
  }
  const { iss, sub, aud, exp, iat, jti, nbf } = object(JSON.parse(decoder.decode(decodeBase64url(encodedClaims))));
  const audiences = typeof aud === "string" ? [aud] : strings(aud);
  const now = Math.floor(Date.now() / 1000);
  const tokenEndpoint = new URL(TOKEN_PATH, env.AUTH_BASE_URL).href;
  if (!audiences.includes(tokenEndpoint) && !audiences.includes(`${oidcIssuer(env)}/oauth2/token`)) {
    throw new Error("Invalid assertion audience");
  }
  if (!nonempty(iss) || !nonempty(sub) || !nonempty(jti, 512) ||
      typeof exp !== "number" || !Number.isSafeInteger(exp) || exp <= now - CLOCK_SKEW ||
      typeof iat !== "number" || !Number.isSafeInteger(iat) || iat > now + CLOCK_SKEW || exp <= iat || exp - iat > 300 ||
      (nbf !== undefined && (typeof nbf !== "number" || !Number.isSafeInteger(nbf) || nbf > now + CLOCK_SKEW || nbf >= exp))) {
    throw new Error("Invalid assertion claims");
  }
  return {
    iss, sub, jti, exp, algorithm: header.alg,
    signature: decodeBase64url(encodedSignature),
    signingInput: encoder.encode(`${encodedHeader}.${encodedClaims}`),
  };
}

async function verifiesAssertion(grant: TrustGrant, assertion: ReturnType<typeof readAssertion>): Promise<boolean> {
  try {
    const key = await importVerificationKey(JSON.parse(grant.public_key_jwk), assertion.algorithm);
    const algorithm = assertion.algorithm === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : "RSASSA-PKCS1-v1_5";
    return await crypto.subtle.verify(algorithm, key, assertion.signature, assertion.signingInput);
  } catch {
    return false;
  }
}

async function fallbackSealingEnvironment(env: Env): Promise<Env> {
  const secret = encoder.encode(env.AUTH_SECRET);
  if (secret.length < 32) throw new Error("AUTH_SECRET must contain at least 32 bytes");
  const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: encoder.encode("workpass:jwt-bearer:sealing:v1"),
  }, key, 256);
  return { ...env, AEAD_SEALING_KEY: base64url(new Uint8Array(bits)), SEALED_STORAGE_CIPHER: "aes256gcm" };
}

async function loadSigningKey(env: Env): Promise<SigningKey> {
  const select = env.DB.prepare("SELECT kid, public_jwk, private_jwk_sealed FROM jwt_bearer_signing_key WHERE id = 'active'");
  const existing = await select.first<SigningKey>();
  if (existing) return existing;

  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const kid = crypto.randomUUID();
  const publicJwk = { ...await crypto.subtle.exportKey("jwk", pair.publicKey), kid, alg: "ES256", use: "sig" };
  const privateJwk = JSON.stringify(await crypto.subtle.exportKey("jwk", pair.privateKey));
  const sealingEnv = env.AEAD_SEALING_KEY === undefined ? await fallbackSealingEnvironment(env) : env;
  const sealed = await sealString(sealingEnv, privateJwk, `workpass:jwt-bearer:${kid}`);
  const envelope = env.AEAD_SEALING_KEY === undefined ? `auth.${sealed}` : sealed;
  await env.DB.prepare(`INSERT INTO jwt_bearer_signing_key (id, kid, private_jwk_sealed, public_jwk, created_at)
    VALUES ('active', ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`)
    .bind(kid, envelope, JSON.stringify(publicJwk), new Date().toISOString()).run();
  // Concurrent first requests must all use the key whose insert won.
  const stored = await select.first<SigningKey>();
  if (!stored) throw new Error("JWT bearer signing key is missing");
  return stored;
}

async function signToken(env: Env, typ: string, claims: Record<string, unknown>): Promise<string> {
  const key = await loadSigningKey(env);
  const fallback = key.private_jwk_sealed.startsWith("auth.");
  const sealingEnv = fallback ? await fallbackSealingEnvironment(env) : env;
  const envelope = fallback ? key.private_jwk_sealed.slice(5) : key.private_jwk_sealed;
  const privateJwk = JSON.parse(await unsealString(sealingEnv, envelope, `workpass:jwt-bearer:${key.kid}`)) as JsonWebKey;
  const signer = await crypto.subtle.importKey("jwk", privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const header = base64url(encoder.encode(JSON.stringify({ typ, alg: "ES256", kid: key.kid })));
  const payload = base64url(encoder.encode(JSON.stringify(claims)));
  const input = `${header}.${payload}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer, encoder.encode(input));
  return `${input}.${base64url(new Uint8Array(signature))}`;
}

function tokenError(error: string, status = 400, basic = false): Response {
  const headers = new Headers(TOKEN_HEADERS);
  if (basic) headers.set("WWW-Authenticate", 'Basic realm="jwt-bearer"');
  return Response.json({ error }, { status, headers });
}

async function readTokenForm(request: Request): Promise<URLSearchParams> {
  if (request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/x-www-form-urlencoded") {
    throw new Error("Expected form data");
  }
  const reader = request.body?.getReader();
  if (!reader) throw new Error("Expected form data");
  const buffer = new Uint8Array(32_768);
  let used = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      if (used + chunk.value.length > buffer.length) {
        await reader.cancel();
        throw new Error("Form data is too large");
      }
      buffer.set(chunk.value, used);
      used += chunk.value.length;
    }
  } finally {
    reader.releaseLock();
  }
  const form = new URLSearchParams(decoder.decode(buffer.subarray(0, used)));
  const names = new Set<string>();
  form.forEach((_, name) => {
    if (names.has(name)) throw new Error("Repeated form parameter");
    names.add(name);
  });
  return form;
}

export async function handleJwtBearerGrantRequest(request: Request, env: Env): Promise<Response> {
  const startedAt = Date.now();
  let form: URLSearchParams;
  try {
    form = await readTokenForm(request);
  } catch {
    return tokenError("invalid_request");
  }
  if (form.get("grant_type") !== JWT_BEARER_GRANT) return tokenError("unsupported_grant_type");
  const rawAssertion = form.get("assertion");
  const tokenType = form.get("requested_token_type") ?? ACCESS_TOKEN_TYPE;
  if (!nonempty(rawAssertion, 16_384) || (tokenType !== ACCESS_TOKEN_TYPE && tokenType !== ID_JAG_TOKEN_TYPE)) {
    return tokenError("invalid_request");
  }
  const authorization = request.headers.get("authorization");
  if (authorization !== null && form.has("client_secret")) return tokenError("invalid_request");
  const basic = authorization !== null && /^Basic\s+/i.test(authorization);
  const invalidClient = () => tokenError("invalid_client", authorization !== null ? 401 : 400, basic);
  let credentials: ClientCredentials = {
    clientId: form.get("client_id") ?? "", secret: form.get("client_secret") ?? undefined, method: "client_secret_post",
  };
  if (authorization !== null) {
    if (!basic) return invalidClient();
    try {
      const { clientId, clientSecret } = decodeBasicCredentials(authorization);
      if (!nonempty(clientId) || !nonempty(clientSecret) || (form.has("client_id") && form.get("client_id") !== clientId)) {
        return invalidClient();
      }
      credentials = { clientId, secret: clientSecret, method: "client_secret_basic" };
    } catch {
      return invalidClient();
    }
  }
  if ((form.has("client_id") || form.has("client_secret")) && !nonempty(credentials.clientId)) return invalidClient();
  if (form.has("client_assertion") || form.has("client_assertion_type")) return tokenError("invalid_request");

  let assertion: ReturnType<typeof readAssertion>;
  try {
    assertion = readAssertion(rawAssertion, env);
  } catch {
    return tokenError("invalid_grant");
  }

  const db = env.DB;
  try {
    // With no client_id, the signed issuer must identify a single client.
    let clientId = credentials.clientId;
    if (!clientId) {
      const { results } = await db.prepare(`SELECT DISTINCT client_id
        FROM jwt_bearer_trust_grants WHERE issuer = ? AND enabled = 1 LIMIT 2`)
        .bind(assertion.iss).all<{ client_id: string }>();
      if (results.length !== 1) return tokenError("invalid_grant");
      clientId = results[0]!.client_id;
    }
    const client = await loadRegisteredClient(env, clientId);
    if (client?.disabled) return invalidClient();
    if (client && client.tokenEndpointAuthMethod !== "none") {
      if (!await authenticateClientSecret(client, credentials)) return invalidClient();
    } else if (authorization !== null || form.has("client_secret")) {
      return invalidClient();
    }
    const disabledApp = await db.prepare(DISABLED_APP).bind(clientId).first();
    if (disabledApp) return invalidClient();

    const candidates = await db.prepare("SELECT * FROM jwt_bearer_trust_grants WHERE issuer = ? AND client_id = ? AND enabled = 1")
      .bind(assertion.iss, clientId).all<TrustGrant>();
    const signatures = await Promise.all(candidates.results.map((grant) => verifiesAssertion(grant, assertion)));
    const verified = candidates.results.filter((_, index) => signatures[index]);
    const grant = verified[0];
    if (!grant || verified.length !== 1) return tokenError("invalid_grant");
    noteAuditClient(clientId, client?.name);

    const resources = strings(JSON.parse(grant.allowed_resources));
    const resource = form.get("resource") ?? (resources.length === 1 ? resources[0] : undefined);
    if (!resource || !resources.includes(resource)) return tokenError("invalid_target");
    const scope = form.get("scope") ?? "";
    const allowedScopes = strings(JSON.parse(grant.allowed_scopes));
    if (scope.length > 2048 || (scope && scope.split(" ").some((part) => !SCOPE_TOKEN.test(part) || !allowedScopes.includes(part)))) {
      return tokenError("invalid_scope");
    }

    const delegated = assertion.sub !== grant.client_id;
    if (delegated && (grant.allow_user_delegation !== 1 ||
        (grant.allowed_subject !== null && grant.allowed_subject !== assertion.sub))) return tokenError("invalid_grant");
    const user = await db.prepare('SELECT role FROM "user" WHERE id = ?').bind(assertion.sub).first<{ role: string | null }>();
    if (delegated) {
      if (!user || user.role?.split(",").some((role) => role.trim() === "admin") ||
          !await userIsActive(env, assertion.sub) || !await userMayUseOidcClient(env, assertion.sub, clientId)) {
        return tokenError("invalid_grant");
      }
    } else if (user) {
      // Workload subjects must not collide with local user identifiers.
      return tokenError("invalid_grant");
    }

    const ttl = grant.ttl_seconds;
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_TTL) return tokenError("server_error", 500);
    const now = Math.floor(Date.now() / 1000);
    const idJag = tokenType === ID_JAG_TOKEN_TYPE;
    const claims = {
      iss: oidcIssuer(env), sub: assertion.sub, aud: resource, client_id: clientId, scope,
      iat: now, exp: now + ttl, jti: crypto.randomUUID(),
      ...(idJag || delegated ? { act: { sub: clientId } } : {}),
    };
    const token = await signToken(env, idJag ? "oauth-id-jag+jwt" : "at+jwt", claims);

    // Reserve the assertion only if its authorization still holds at commit.
    // Keep the reservation through the full acceptance window, including skew.
    const replayExpires = new Date((assertion.exp + CLOCK_SKEW) * 1000).toISOString();
    const currentSubject = delegated
      ? 'EXISTS (SELECT 1 FROM "user" WHERE id = ? AND COALESCE(banned, 0) = 0 AND role IS ?)'
      : 'NOT EXISTS (SELECT 1 FROM "user" WHERE id = ?)';
    const reserved = await db.prepare(`INSERT INTO jwt_bearer_jti_cache (issuer, jti, expires_at)
      SELECT ?, ?, ? WHERE ? > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        AND EXISTS (SELECT 1 FROM jwt_bearer_trust_grants WHERE id = ? AND enabled = 1 AND updated_at = ?)
        AND NOT EXISTS (${DISABLED_APP}) AND ${currentSubject}
      ON CONFLICT (issuer, jti) DO NOTHING`).bind(
      assertion.iss, assertion.jti, replayExpires, replayExpires, grant.id, grant.updated_at, clientId,
      assertion.sub, ...(delegated ? [user?.role ?? null] : []),
    ).run();
    if (reserved.meta.changes !== 1) return tokenError("invalid_grant");

    await insertAuditEvent(env, {
      id: crypto.randomUUID(), actor_user_id: null, target_user_id: delegated ? assertion.sub : null,
      event_type: "oauth.jwt_bearer.issue", outcome: "success", request_path: TOKEN_PATH,
      event_context: { grantId: grant.id, clientId, resource, scope, issuedTokenType: tokenType },
    });
    if (delegated) {
      await recordFirstAppAccess(env, { userId: assertion.sub, protocol: "oidc", binding: clientId,
        path: TOKEN_PATH, startedAt, serverRequest: true });
      // The main OAuth endpoint observes issuance after its own token response checks.
      if (new URL(request.url).pathname === TOKEN_PATH) {
        const subject = `oidc:${clientId}`;
        disclose(env, subject, assertion.sub, "access_token", claims);
        recordAppActivity(env, { subject, userId: assertion.sub, kind: "issuance", method: JWT_BEARER_GRANT, serverRequest: true });
      }
    }
    return Response.json({ access_token: token, issued_token_type: tokenType, token_type: "Bearer", expires_in: ttl, scope }, { headers: TOKEN_HEADERS });
  } catch (error) {
    console.error("JWT bearer issuance failed", { name: error instanceof Error ? error.name : "UnknownError" });
    return tokenError("server_error", 500);
  }
}

export const jwtBearerProtocolRoutes = new Hono<{ Bindings: Env }>();
jwtBearerProtocolRoutes.post(TOKEN_PATH, (context) => handleJwtBearerGrantRequest(context.req.raw, context.env));
jwtBearerProtocolRoutes.get(JWKS_PATH, async (context) => {
  const key = await loadSigningKey(context.env);
  return context.json({ keys: [JSON.parse(key.public_jwk)] }, 200, { "Cache-Control": "public, max-age=300" });
});

function adminGrant(row: TrustGrant) {
  return {
    id: row.id, name: row.name, clientId: row.client_id, issuer: row.issuer, allowedSubject: row.allowed_subject,
    publicKeyJwk: JSON.parse(row.public_key_jwk), allowedResources: strings(JSON.parse(row.allowed_resources)),
    allowedScopes: strings(JSON.parse(row.allowed_scopes)), allowUserDelegation: row.allow_user_delegation === 1,
    ttlSeconds: row.ttl_seconds, enabled: row.enabled === 1, createdAt: row.created_at, updatedAt: row.updated_at,
  };
}

async function readAdminGrant(request: Request) {
  const input = object(await request.json());
  const { name, clientId, issuer, publicKeyJwk, allowUserDelegation = false, allowedSubject = null, ttlSeconds = DEFAULT_TTL } = input;
  if (!nonempty(name, 200) || !nonempty(clientId) || !nonempty(issuer) ||
      typeof allowUserDelegation !== "boolean" || (allowedSubject !== null && !nonempty(allowedSubject)) ||
      typeof ttlSeconds !== "number" || !Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > MAX_TTL) {
    throw new Error("Invalid trust grant");
  }
  const resources = strings(input.allowedResources ?? []);
  const scopes = strings(input.allowedScopes ?? []);
  if (scopes.some((scope) => !SCOPE_TOKEN.test(scope))) throw new Error("Invalid scope token");
  const jwk = object(publicKeyJwk);
  if (JSON.stringify(jwk).length > 8192) throw new Error("Public key is too large");
  await importVerificationKey(jwk, jwk.alg);
  return [name.trim(), clientId.trim(), issuer.trim(), allowedSubject?.trim() ?? null, JSON.stringify(jwk),
    JSON.stringify(resources), JSON.stringify(scopes), Number(allowUserDelegation), ttlSeconds] as const;
}

type AdminEnv = { Bindings: Env };

function asAdministrator(handler: (context: Context<AdminEnv>, userId: string) => Promise<Response>): Handler<AdminEnv> {
  return async (context) => {
    const administrator = await requireAdministrator(context);
    if (administrator instanceof Response) return administrator;
    return handler(context, administrator.userId);
  };
}

export const jwtBearerAdminRoutes = new Hono<AdminEnv>();

jwtBearerAdminRoutes.get(GRANTS_PATH, asAdministrator(async (context) => {
  const { results } = await context.env.DB.prepare("SELECT * FROM jwt_bearer_trust_grants ORDER BY name, id").all<TrustGrant>();
  return context.json({ grants: results.map(adminGrant) });
}));

jwtBearerAdminRoutes.post(GRANTS_PATH, asAdministrator(async (context, userId) => {
  const input = await readAdminGrant(context.req.raw).catch(() => null);
  if (!input) return context.json({ error: "invalid_request" }, 400);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const row = await context.env.DB.prepare(`INSERT INTO jwt_bearer_trust_grants
    (id, name, client_id, issuer, allowed_subject, public_key_jwk, allowed_resources, allowed_scopes,
     allow_user_delegation, ttl_seconds, created_by, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
    .bind(id, ...input, userId, now, now).first<TrustGrant>();
  return context.json({ grant: adminGrant(row!) }, 201);
}));

jwtBearerAdminRoutes.put(`${GRANTS_PATH}/:id`, asAdministrator(async (context) => {
  const input = await readAdminGrant(context.req.raw).catch(() => null);
  if (!input) return context.json({ error: "invalid_request" }, 400);
  const row = await context.env.DB.prepare(`UPDATE jwt_bearer_trust_grants SET
    name = ?, client_id = ?, issuer = ?, allowed_subject = ?, public_key_jwk = ?, allowed_resources = ?,
    allowed_scopes = ?, allow_user_delegation = ?, ttl_seconds = ?, updated_at = ? WHERE id = ? RETURNING *`)
    .bind(...input, new Date().toISOString(), context.req.param("id")).first<TrustGrant>();
  if (!row) return context.json({ error: "not_found" }, 404);
  return context.json({ grant: adminGrant(row) });
}));

jwtBearerAdminRoutes.delete(`${GRANTS_PATH}/:id`, asAdministrator(async (context) => {
  const result = await context.env.DB.prepare("DELETE FROM jwt_bearer_trust_grants WHERE id = ?").bind(context.req.param("id")).run();
  if (result.meta.changes !== 1) return context.json({ error: "not_found" }, 404);
  return context.body(null, 204);
}));

for (const action of ["enable", "disable"] as const) {
  jwtBearerAdminRoutes.post(`${GRANTS_PATH}/:id/${action}`, asAdministrator(async (context) => {
    const row = await context.env.DB.prepare("UPDATE jwt_bearer_trust_grants SET enabled = ?, updated_at = ? WHERE id = ? RETURNING *")
      .bind(Number(action === "enable"), new Date().toISOString(), context.req.param("id")).first<TrustGrant>();
    if (!row) return context.json({ error: "not_found" }, 404);
    return context.json({ grant: adminGrant(row) });
  }));
}
