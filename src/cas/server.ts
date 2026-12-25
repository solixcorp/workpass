import { Hono, type Context, type Handler } from "hono";
import { enforceAppAuthorization } from "../access/oidc-gate";
import { auditStandaloneOperation } from "../audit/store";
import { createAuth, idTokenProfileClaims } from "../auth/config";
import { decodeBase64Url } from "../auth/routes";
import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { base64url as base64Url } from "../mfa/push-store";
import { getObjectAttributes } from "../objects/attributes";
import { authenticateClientSecret, clientAllowsGrant, loadRegisteredClient, readClientCredentials } from "../oauth/client-registry";
import { requireAdministrator } from "../security/authorization";
import { issuanceAllowed, userIsActive } from "../security/issuance-guard";
import { usableSecondFactors } from "../security/step-up";
import { constantTimeTokenMatches } from "../security/tokens";
import { recordFirstAppAccess } from "../security/first-app-access";
import { disclose } from "../applications/disclosures";
import { recordAppActivity } from "../applications/activity-store";

type Bindings = { Bindings: Env };
type CasContext = Context<Bindings>;
type JsonObject = Record<string, unknown>;
type SigningJwk = JsonWebKey & { kid: string; alg: "ES256"; use: "sig" };

const slugPattern = /^[a-z0-9][a-z0-9-]{1,62}$/;
const grants = ["authorization_code", "client_credentials"] as const;
type Grant = (typeof grants)[number];
const scopePattern = /^[\x21\x23-\x5b\x5d-\x7e]{1,100}$/;
const verifierPattern = /^[A-Za-z0-9._~-]{43,128}$/;
const challengePattern = /^[A-Za-z0-9_-]{43}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const curve = { name: "ECDSA", namedCurve: "P-256" };
const signatureAlgorithm = { name: "ECDSA", hash: "SHA-256" };
const protectedClaims = new Set([
  "__proto__", "constructor", "prototype", "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "client_id", "scp",
  "scope", "gty", "nonce", "azp", "at_hash", "c_hash", "s_hash", "auth_time", "acr", "amr", "sid", "cnf", "active",
]);

interface ClaimRule {
  name: string;
  source: "email" | "name" | "groups" | "attribute";
  attribute?: string;
  scope?: string;
}

interface ServerRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  audiences: string;
  scopes: string;
  claim_rules: string;
  access_token_ttl_seconds: number;
  signing_kid: string;
  private_jwk_encrypted: string;
  public_jwk: string;
  previous_public_jwk: string | null;
  enabled: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface PolicyRow {
  id: string;
  name: string;
  allowed_client_ids: string;
  allowed_group_ids: string;
  allowed_grants: string;
  enabled: number;
  created_at: string;
}

interface AuthCode {
  user_id: string;
  redirect_uri: string;
  scope: string;
  audience: string;
  code_challenge: string;
  nonce: string | null;
}

function validSlug(slug: unknown): slug is string {
  return typeof slug === "string" && slug !== "v1" && slugPattern.test(slug);
}

function asObject(value: unknown): JsonObject | null {
  return value && typeof value === "object" && !Array.isArray(value) ? value as JsonObject : null;
}

function stringList(value: unknown, pattern = /^[^\x00-\x20\x7f]{1,2048}$/): string[] {
  if (!Array.isArray(value) || value.length > 100 || value.some((entry) => typeof entry !== "string" || !pattern.test(entry))) {
    throw new Error("Invalid list");
  }
  return [...new Set<string>(value)];
}

function text(value: unknown, limit: number, required = true): string {
  if (typeof value !== "string" || value.length > limit || (required && !value.trim())) throw new Error("Invalid text");
  return value.trim();
}

function parseClaimRules(value: unknown, scopes: string[]): ClaimRule[] {
  if (!Array.isArray(value) || value.length > 32) throw new Error("Invalid claim rules");
  const names = new Set<string>();
  return value.map((entry: unknown) => {
    const rule = asObject(entry);
    if (!rule) throw new Error("Invalid claim rule");
    const { source, attribute, scope } = rule;
    const name = text(rule.name, 128);
    if (!/^[A-Za-z0-9_.:/-]+$/.test(name) || protectedClaims.has(name) || names.has(name)) throw new Error("Invalid claim name");
    if (source !== "email" && source !== "name" && source !== "groups" && source !== "attribute") throw new Error("Invalid claim source");
    if (source === "attribute" && (typeof attribute !== "string" || !/^[A-Za-z0-9_.:-]{1,64}$/.test(attribute))) throw new Error("Invalid attribute");
    if (scope !== undefined && (typeof scope !== "string" || !scopes.includes(scope))) throw new Error("Invalid claim scope");
    names.add(name);
    return { name, source, ...(source === "attribute" ? { attribute: attribute as string } : {}), ...(scope === undefined ? {} : { scope }) };
  });
}

function serverInput(input: JsonObject, previous: ServerRow | null) {
  const slug = input.slug === undefined ? previous?.slug : input.slug;
  if (!validSlug(slug) || (previous && slug !== previous.slug)) throw new Error("Invalid issuer slug");
  const name = text(input.name === undefined ? previous?.name : input.name, 128);
  const description = text(input.description === undefined ? previous?.description ?? "" : input.description, 2000, false);
  const audiences = stringList(input.audiences === undefined && previous ? JSON.parse(previous.audiences) : input.audiences);
  if (!audiences.length) throw new Error("An audience is required");
  const scopes = stringList(input.scopes === undefined ? JSON.parse(previous?.scopes ?? "[]") : input.scopes, scopePattern);
  const claimRules = parseClaimRules(input.claimRules === undefined ? JSON.parse(previous?.claim_rules ?? "[]") : input.claimRules, scopes);
  const ttl = input.accessTokenTtlSeconds === undefined ? previous?.access_token_ttl_seconds ?? 3600 : input.accessTokenTtlSeconds;
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1 || ttl > 86400) throw new Error("Invalid token lifetime");
  return { slug, name, description, audiences, scopes, claimRules, ttl };
}

function policyInput(input: JsonObject) {
  const name = text(input.name, 128);
  const clients = stringList(input.allowedClientIds === undefined ? [] : input.allowedClientIds);
  const groups = stringList(input.allowedGroupIds === undefined ? [] : input.allowedGroupIds);
  const allowedGrants = stringList(input.allowedGrants === undefined ? grants : input.allowedGrants);
  if (!allowedGrants.length || allowedGrants.some((grant) => !grants.includes(grant as Grant))) throw new Error("Invalid grant");
  const enabled = input.enabled === undefined ? true : input.enabled;
  if (typeof enabled !== "boolean") throw new Error("Invalid policy status");
  return { name, clients, groups, allowedGrants, enabled };
}

function issuer(env: Env, slug: string): string {
  return `${new URL(env.AUTH_BASE_URL).origin}/oauth2/${slug}`;
}

function serverView(env: Env, row: ServerRow) {
  const iss = issuer(env, row.slug);
  return {
    id: row.id, slug: row.slug, name: row.name, description: row.description,
    audiences: JSON.parse(row.audiences) as string[], scopes: JSON.parse(row.scopes) as string[],
    claimRules: JSON.parse(row.claim_rules) as ClaimRule[], accessTokenTtlSeconds: row.access_token_ttl_seconds,
    signingKid: row.signing_kid, enabled: row.enabled === 1, createdBy: row.created_by,
    createdAt: row.created_at, updatedAt: row.updated_at, issuer: iss,
    discoveryUrl: `${iss}/.well-known/openid-configuration`, tokenUrl: `${iss}/token`, jwksUrl: `${iss}/jwks`,
  };
}

function policyView(row: PolicyRow) {
  return {
    id: row.id, name: row.name, enabled: row.enabled === 1, createdAt: row.created_at,
    allowedClientIds: JSON.parse(row.allowed_client_ids) as string[],
    allowedGroupIds: JSON.parse(row.allowed_group_ids) as string[],
    allowedGrants: JSON.parse(row.allowed_grants) as Grant[],
  };
}

function loadServer(env: Env, slug: string, enabledOnly = false): Promise<ServerRow | null> {
  return env.DB.prepare(`SELECT * FROM custom_authorization_servers WHERE slug = ?${enabledOnly ? " AND enabled = 1" : ""}`)
    .bind(slug).first<ServerRow>();
}

function keyContext(slug: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(`workpass:cas:key:${slug}`);
}

async function fallbackKey(env: Env, slug: string): Promise<CryptoKey> {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is required");
  const root = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: keyContext(slug) },
    root, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function newSigningKey(env: Env, slug: string) {
  const { publicKey, privateKey } = await crypto.subtle.generateKey(curve, true, ["sign", "verify"]);
  const kid = crypto.randomUUID();
  const publicJwk: SigningJwk = { ...await crypto.subtle.exportKey("jwk", publicKey), kid, alg: "ES256", use: "sig" };
  const plaintext = JSON.stringify(await crypto.subtle.exportKey("jwk", privateKey));
  const context = keyContext(slug);
  if (env.AEAD_SEALING_KEY) {
    const encrypted = await sealString(env, plaintext, decoder.decode(context));
    return { kid, publicJwk: JSON.stringify(publicJwk), encrypted };
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: context },
    await fallbackKey(env, slug), encoder.encode(plaintext));
  return { kid, publicJwk: JSON.stringify(publicJwk), encrypted: `hkdf1.${base64Url(iv)}.${base64Url(new Uint8Array(ciphertext))}` };
}

async function signingKey(env: Env, row: ServerRow): Promise<CryptoKey> {
  const envelope = row.private_jwk_encrypted;
  const context = keyContext(row.slug);
  let plaintext: string;
  if (envelope.startsWith("hkdf1.")) {
    const [, iv, ciphertext] = envelope.split(".");
    const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64Url(iv), additionalData: context },
      await fallbackKey(env, row.slug), decodeBase64Url(ciphertext));
    plaintext = decoder.decode(bytes);
  } else {
    plaintext = await unsealString(env, envelope, decoder.decode(context));
  }
  return crypto.subtle.importKey("jwk", JSON.parse(plaintext) as JsonWebKey, curve, false, ["sign"]);
}

function publishedKeys(server: ServerRow): SigningJwk[] {
  return [server.public_jwk, ...(server.previous_public_jwk ? [server.previous_public_jwk] : [])]
    .map((encoded) => JSON.parse(encoded) as SigningJwk);
}

async function jwt(key: CryptoKey, kid: string, typ: "at+jwt" | "JWT", claims: JsonObject): Promise<string> {
  const payload = `${base64Url(encoder.encode(JSON.stringify({ alg: "ES256", kid, typ })))}.${base64Url(encoder.encode(JSON.stringify(claims)))}`;
  const signature = await crypto.subtle.sign(signatureAlgorithm, key, encoder.encode(payload));
  return `${payload}.${base64Url(new Uint8Array(signature))}`;
}

const adminPath = "/authorization-servers";
const serverPath = `${adminPath}/:slug`;
export const customAuthServerAdminRoutes = new Hono<Bindings>();

function adminRoute(event: string, handler: (c: CasContext, userId: string) => Promise<Response>): Handler<Bindings> {
  return async (c) => {
    c.header("Cache-Control", "no-store");
    const admin = await requireAdministrator(c);
    if (admin instanceof Response) return admin;
    return auditStandaloneOperation(c.env, `custom_authorization_server.${event}`, c.req.path, async () => ({
      response: await handler(c, admin.userId), actorUserId: admin.userId,
    }));
  };
}

const notFound = (c: CasContext) => c.json({ error: "Authorization server not found" }, 404);

customAuthServerAdminRoutes.get(adminPath, adminRoute("list", async (c) => {
  const { results } = await c.env.DB.prepare("SELECT * FROM custom_authorization_servers ORDER BY name, slug").all<ServerRow>();
  return c.json({ servers: results.map((row) => serverView(c.env, row)) });
}));

customAuthServerAdminRoutes.get(serverPath, adminRoute("read", async (c) => {
  const row = await loadServer(c.env, c.req.param("slug")!);
  if (!row) return notFound(c);
  const { results } = await c.env.DB.prepare("SELECT * FROM custom_auth_server_policies WHERE server_id = ? ORDER BY created_at, id")
    .bind(row.id).all<PolicyRow>();
  return c.json({ server: serverView(c.env, row), policies: results.map(policyView) });
}));

async function saveServer(c: CasContext, userId: string, previous: ServerRow | null): Promise<Response> {
  const body = asObject(await c.req.json().catch(() => null));
  let input: ReturnType<typeof serverInput>;
  try {
    if (!body) throw new Error("Missing server input");
    input = serverInput(body, previous);
  } catch {
    return c.json({ error: "Invalid authorization server settings" }, 400);
  }
  const now = new Date().toISOString();
  const values = [input.name, input.description, JSON.stringify(input.audiences), JSON.stringify(input.scopes), JSON.stringify(input.claimRules), input.ttl];
  if (previous) {
    const updated = await c.env.DB.prepare(`UPDATE custom_authorization_servers SET name = ?, description = ?, audiences = ?,
      scopes = ?, claim_rules = ?, access_token_ttl_seconds = ?, updated_at = ? WHERE id = ? RETURNING *`)
      .bind(...values, now, previous.id).first<ServerRow>();
    return updated ? c.json({ server: serverView(c.env, updated) }) : notFound(c);
  }
  const key = await newSigningKey(c.env, input.slug);
  const created = await c.env.DB.prepare(`INSERT INTO custom_authorization_servers (id, slug, name, description, audiences,
    scopes, claim_rules, access_token_ttl_seconds, signing_kid, private_jwk_encrypted, public_jwk, created_by, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING RETURNING *`)
    .bind(crypto.randomUUID(), input.slug, ...values, key.kid, key.encrypted, key.publicJwk, userId, now, now).first<ServerRow>();
  return created ? c.json({ server: serverView(c.env, created) }, 201) : c.json({ error: "Issuer slug already exists" }, 409);
}

customAuthServerAdminRoutes.post(adminPath, adminRoute("create", (c, userId) => saveServer(c, userId, null)));
customAuthServerAdminRoutes.put(serverPath, adminRoute("update", async (c, userId) => {
  const row = await loadServer(c.env, c.req.param("slug")!);
  return row ? saveServer(c, userId, row) : notFound(c);
}));

customAuthServerAdminRoutes.delete(serverPath, adminRoute("delete", async (c) => {
  const row = await loadServer(c.env, c.req.param("slug")!);
  if (!row) return notFound(c);
  if (row.enabled) return c.json({ error: "Disable the authorization server before deleting it" }, 409);
  const [, deleted] = await c.env.DB.batch([
    c.env.DB.prepare(`DELETE FROM custom_auth_codes WHERE server_id IN
      (SELECT id FROM custom_authorization_servers WHERE id = ? AND enabled = 0)`).bind(row.id),
    c.env.DB.prepare("DELETE FROM custom_authorization_servers WHERE id = ? AND enabled = 0").bind(row.id),
  ]);
  return deleted.meta.changes ? c.json({ deleted: true }) : c.json({ error: "Authorization server changed" }, 409);
}));

for (const action of ["enable", "disable"] as const) {
  customAuthServerAdminRoutes.post(`${serverPath}/${action}`, adminRoute(action, async (c) => {
    const slug = c.req.param("slug")!;
    const enabled = action === "enable";
    const update = c.env.DB.prepare("UPDATE custom_authorization_servers SET enabled = ?, updated_at = ? WHERE slug = ? RETURNING *")
      .bind(Number(enabled), new Date().toISOString(), slug);
    const [result] = await c.env.DB.batch<ServerRow>(enabled ? [update] : [update,
      c.env.DB.prepare(`DELETE FROM custom_auth_codes WHERE server_id IN
        (SELECT id FROM custom_authorization_servers WHERE slug = ?)`).bind(slug),
    ]);
    const row = result.results[0];
    return row ? c.json({ server: serverView(c.env, row) }) : notFound(c);
  }));
}

customAuthServerAdminRoutes.post(`${serverPath}/rotate-key`, adminRoute("rotate_key", async (c) => {
  const row = await loadServer(c.env, c.req.param("slug")!);
  if (!row) return notFound(c);
  const key = await newSigningKey(c.env, row.slug);
  const rotated = await c.env.DB.prepare(`UPDATE custom_authorization_servers SET previous_public_jwk = public_jwk,
    public_jwk = ?, private_jwk_encrypted = ?, signing_kid = ?, updated_at = ? WHERE id = ? AND signing_kid = ? RETURNING *`)
    .bind(key.publicJwk, key.encrypted, key.kid, new Date().toISOString(), row.id, row.signing_kid).first<ServerRow>();
  return rotated ? c.json({ server: serverView(c.env, rotated) }) : c.json({ error: "Authorization server changed" }, 409);
}));

customAuthServerAdminRoutes.post(`${serverPath}/policies`, adminRoute("create_policy", async (c) => {
  const row = await loadServer(c.env, c.req.param("slug")!);
  if (!row) return notFound(c);
  const body = asObject(await c.req.json().catch(() => null));
  let input: ReturnType<typeof policyInput>;
  try {
    if (!body) throw new Error("Missing policy input");
    input = policyInput(body);
  } catch {
    return c.json({ error: "Invalid access policy settings" }, 400);
  }
  const policy = await c.env.DB.prepare(`INSERT INTO custom_auth_server_policies
    (id, name, allowed_client_ids, allowed_group_ids, allowed_grants, enabled, created_at, server_id)
    SELECT ?, ?, ?, ?, ?, ?, ?, id FROM custom_authorization_servers WHERE id = ? RETURNING *`)
    .bind(crypto.randomUUID(), input.name, JSON.stringify(input.clients), JSON.stringify(input.groups),
      JSON.stringify(input.allowedGrants), Number(input.enabled), new Date().toISOString(), row.id).first<PolicyRow>();
  return policy ? c.json({ policy: policyView(policy) }, 201) : notFound(c);
}));

const deletePolicy = adminRoute("delete_policy", async (c) => {
  const policyId = c.req.param("policyId") ?? c.req.query("policyId");
  if (!policyId) return c.json({ error: "Access policy ID is required" }, 400);
  const result = await c.env.DB.prepare(`DELETE FROM custom_auth_server_policies WHERE id = ? AND server_id IN
    (SELECT id FROM custom_authorization_servers WHERE slug = ?)`).bind(policyId, c.req.param("slug")!).run();
  return result.meta.changes ? c.json({ deleted: true }) : c.json({ error: "Access policy not found" }, 404);
});
customAuthServerAdminRoutes.delete(`${serverPath}/policies/:policyId`, deletePolicy);
customAuthServerAdminRoutes.delete(`${serverPath}/policies`, deletePolicy);

// A policy explicitly allows a client and grant. Group-bound policies apply only to user grants.
const matchingClientPolicy = `SELECT 1 FROM custom_auth_server_policies p WHERE p.server_id = ? AND p.enabled = 1
  AND ? IN (SELECT value FROM json_each(p.allowed_client_ids))
  AND ? IN (SELECT value FROM json_each(p.allowed_grants))`;
const matchingPolicy = `${matchingClientPolicy}
  AND (json_array_length(p.allowed_group_ids) = 0 OR EXISTS (
    SELECT 1 FROM directory_group_members m JOIN directory_groups g ON g.id = m.group_id
    WHERE m.user_id = ? AND m.group_id IN (SELECT value FROM json_each(p.allowed_group_ids))
  ))`;

async function policyAllows(env: Env, serverId: string, clientId: string, grant: Grant, userId: string | null): Promise<boolean> {
  return !!await env.DB.prepare(matchingPolicy).bind(serverId, clientId, grant, userId).first();
}

async function clientRegistration(env: Env, clientId: string) {
  return env.DB.prepare('SELECT redirectUris, dpopBoundAccessTokens FROM "oauthClient" WHERE clientId = ? AND disabled = 0')
    .bind(clientId).first<{ redirectUris: string | null; dpopBoundAccessTokens: number | null }>();
}

function requestScopes(server: ServerRow, value: string | null): string[] | null {
  const available = JSON.parse(server.scopes) as string[];
  const requested = [...new Set((value ?? "").split(" ").filter(Boolean))];
  return requested.every((scope) => available.includes(scope)) ? requested : null;
}

function requestAudience(server: ServerRow, params: URLSearchParams): string | null {
  const audiences = JSON.parse(server.audiences) as string[];
  const audience = params.get("audience");
  const resource = params.get("resource");
  if (audience !== null && resource !== null && audience !== resource) return null;
  const requested = audience ?? resource ?? audiences[0];
  return audiences.includes(requested) ? requested : null;
}

function hasDuplicates(params: URLSearchParams): boolean {
  const seen = new Set<string>();
  let duplicate = false;
  params.forEach((_, key) => {
    if (seen.has(key)) duplicate = true;
    seen.add(key);
  });
  return duplicate;
}

async function formParams(c: CasContext): Promise<URLSearchParams | null> {
  if (c.req.header("content-type")?.split(";", 1)[0]?.trim().toLowerCase() !== "application/x-www-form-urlencoded") return null;
  const body = await c.req.text();
  if (body.length > 32_768) return null;
  const params = new URLSearchParams(body);
  return hasDuplicates(params) ? null : params;
}

async function tokenClient(c: CasContext, params: URLSearchParams, allowPublic: boolean) {
  const header = c.req.header("authorization");
  if (header && (params.has("client_id") || params.has("client_secret"))) return null;
  const normalized = header?.replace(/^basic /i, "Basic ");
  if (normalized && !normalized.startsWith("Basic ")) return null;
  const credentials = readClientCredentials(normalized, {
    client_id: params.get("client_id") ?? undefined,
    client_secret: params.get("client_secret") ?? undefined,
  });
  if (!credentials.clientId) return null;
  const client = await loadRegisteredClient(c.env, credentials.clientId);
  if (!client || client.disabled) return null;
  if (client.tokenEndpointAuthMethod === "none") {
    return allowPublic && !header && !params.has("client_secret") ? client : null;
  }
  return await authenticateClientSecret(client, credentials) ? client : null;
}

function invalidClient(c: CasContext) {
  if (c.req.header("authorization")) c.header("WWW-Authenticate", 'Basic realm="custom-authorization-server"');
  return c.json({ error: "invalid_client" }, 401);
}

async function hashCode(value: string): Promise<string> {
  return base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value))));
}

function authorizationRedirect(c: CasContext, target: URL, server: ServerRow, state: string | null, result: { code: string } | { error: string }) {
  target.searchParams.delete("code");
  target.searchParams.delete("error");
  target.searchParams.delete("state");
  for (const [key, value] of Object.entries(result)) target.searchParams.set(key, value);
  target.searchParams.set("iss", issuer(c.env, server.slug));
  if (state !== null) target.searchParams.set("state", state);
  return c.redirect(target.href, 302);
}

async function authorize(c: CasContext, server: ServerRow): Promise<Response> {
  const requestUrl = new URL(c.req.url);
  const params = requestUrl.searchParams;
  const returnTo = `${requestUrl.pathname}${requestUrl.search}`;
  if (hasDuplicates(params) || returnTo.length > 2048) return c.json({ error: "invalid_request" }, 400);
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const client = clientId && await loadRegisteredClient(c.env, clientId);
  const registration = client && !client.disabled ? await clientRegistration(c.env, clientId) : null;
  const redirects = JSON.parse(registration?.redirectUris ?? "[]") as string[];
  if (!client || !registration || !redirectUri || !redirects.includes(redirectUri)) return c.json({ error: "invalid_request" }, 400);
  const target = URL.parse(redirectUri);
  if (!target || target.hash || target.username || target.password || /^(javascript|data|file|vbscript):$/i.test(target.protocol)) {
    return c.json({ error: "invalid_request" }, 400);
  }
  const state = params.get("state");
  const reject = (error: string) => authorizationRedirect(c, target, server, state, { error });
  if (params.get("response_type") !== "code") return reject("unsupported_response_type");
  const prompt = params.get("prompt");
  if ((prompt !== null && prompt !== "none") || params.has("max_age") ||
      (params.has("response_mode") && params.get("response_mode") !== "query")) return reject("invalid_request");
  if (!clientAllowsGrant(client.grantTypes, "authorization_code") || registration.dpopBoundAccessTokens === 1) return reject("unauthorized_client");
  const challenge = params.get("code_challenge") ?? "";
  if (params.get("code_challenge_method") !== "S256" || !challengePattern.test(challenge)) return reject("invalid_request");
  const scopes = requestScopes(server, params.get("scope"));
  if (!scopes) return reject("invalid_scope");
  const audience = requestAudience(server, params);
  if (!audience) return reject("invalid_target");
  const allowed = await c.env.DB.prepare(matchingClientPolicy).bind(server.id, clientId, "authorization_code").first();
  if (!allowed) return reject("access_denied");
  const auth = createAuth(c.env);
  const session = await auth.api.getSession({ headers: c.req.raw.headers });
  // WorkPass's own sign-in: it asks for what is missing, a second factor too, and comes back here.
  const signIn = () => c.redirect(`/auth/login?${new URLSearchParams({ redirect: returnTo })}`, 302);
  if (!session || !await userIsActive(c.env, session.user.id)) return prompt === "none" ? reject("login_required") : signIn();
  const refused = await enforceAppAuthorization(c.req.raw, c.env, clientId, session);
  if (refused) {
    if (refused.status === 401) return prompt === "none" ? reject("login_required") : refused;
    if (refused.status >= 500) return reject("temporarily_unavailable");
    if (refused.status < 400) return prompt === "none" ? reject("interaction_required") : refused;
    const { reason, error } = await refused.json<{ reason?: unknown; error?: unknown }>().catch(() => ({ reason: undefined, error: undefined }));
    if (prompt === "none" && error === "interaction_required") return reject("interaction_required");
    // Someone with no factor to show would only come round again: WorkPass lets them in to set one up.
    if (reason === "step_up_required" || (reason === "mfa_required" && (await usableSecondFactors(c.env, session.user.id)).length > 0)) {
      return prompt === "none" ? reject("interaction_required") : signIn();
    }
    recordAppActivity(c.env, { subject: `oidc:${clientId}`, userId: session.user.id, kind: "authorization", method: "oidc", reason: "app-policy-denied" });
    return reject("access_denied");
  }
  if (!await issuanceAllowed(c.env, session)) return reject("access_denied");

  const code = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const inserted = await c.env.DB.prepare(`INSERT INTO custom_auth_codes
      (code_hash, server_id, client_id, user_id, redirect_uri, scope, audience, code_challenge, nonce, expires_at)
    SELECT ?, id, ?, ?, ?, ?, ?, ?, ?, ? FROM custom_authorization_servers WHERE id = ? AND updated_at = ? AND enabled = 1
      AND EXISTS (${matchingPolicy})`)
    .bind(await hashCode(code), clientId, session.user.id, redirectUri, scopes.join(" "), audience, challenge,
      params.get("nonce"), expiresAt, server.id, server.updated_at, server.id, clientId, "authorization_code", session.user.id).run();
  if (!inserted.meta.changes) return reject("access_denied");
  recordAppActivity(c.env, { subject: `oidc:${clientId}`, userId: session.user.id, kind: "authorization", method: "oidc" });
  return authorizationRedirect(c, target, server, state, { code });
}

async function userClaims(env: Env, server: ServerRow, userId: string, scopes: string[]) {
  const user = await env.DB.prepare('SELECT email, name, emailVerified FROM "user" WHERE id = ? AND COALESCE(banned, 0) = 0')
    .bind(userId).first<{ email: string; name: string; emailVerified: number | boolean }>();
  if (!user) return null;
  const rules = (JSON.parse(server.claim_rules) as ClaimRule[]).filter((rule) => !rule.scope || scopes.includes(rule.scope));
  const groupNames = rules.some((rule) => rule.source === "groups") ? (await env.DB.prepare(`SELECT g.name
    FROM directory_group_members m JOIN directory_groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.name LIMIT 100`)
    .bind(userId).all<{ name: string }>()).results.map((group) => group.name) : [];
  const attributes = rules.some((rule) => rule.source === "attribute") ? (await getObjectAttributes(env, "user", userId)).attributes : {};
  const custom: JsonObject = {};
  for (const rule of rules) {
    if (protectedClaims.has(rule.name)) continue;
    if (rule.source === "attribute") {
      if (rule.attribute && Object.hasOwn(attributes, rule.attribute)) custom[rule.name] = attributes[rule.attribute];
    } else {
      custom[rule.name] = rule.source === "groups" ? groupNames : user[rule.source];
    }
  }
  return { custom, profile: idTokenProfileClaims({ ...user, emailVerified: Boolean(user.emailVerified) }, scopes) };
}

async function token(c: CasContext, server: ServerRow): Promise<Response> {
  const startedAt = Date.now();
  const params = await formParams(c);
  if (!params) return c.json({ error: "invalid_request" }, 400);
  const grant = params.get("grant_type");
  if (grant !== "authorization_code" && grant !== "client_credentials") return c.json({ error: "unsupported_grant_type" }, 400);
  const client = await tokenClient(c, params, grant === "authorization_code");
  if (!client) return invalidClient(c);
  const registration = await clientRegistration(c.env, client.clientId);
  if (!registration || registration.dpopBoundAccessTokens === 1 || !clientAllowsGrant(client.grantTypes, grant)) {
    return c.json({ error: "unauthorized_client" }, 400);
  }

  const invalidGrant = () => c.json({ error: "invalid_grant" }, 400);
  let code: AuthCode | null = null;
  let codeHash: string | null = null;
  let scopes: string[] | null;
  let audience: string | null;
  if (grant === "authorization_code") {
    const value = params.get("code") ?? "";
    const verifier = params.get("code_verifier") ?? "";
    if (!challengePattern.test(value) || !verifierPattern.test(verifier)) return invalidGrant();
    codeHash = await hashCode(value);
    code = await c.env.DB.prepare(`SELECT * FROM custom_auth_codes WHERE code_hash = ? AND server_id = ? AND client_id = ?
      AND consumed_at IS NULL AND expires_at > ?`).bind(codeHash, server.id, client.clientId, new Date().toISOString()).first<AuthCode>();
    if (!code || code.redirect_uri !== params.get("redirect_uri") ||
        !(JSON.parse(registration.redirectUris ?? "[]") as string[]).includes(code.redirect_uri) ||
        !constantTimeTokenMatches(await hashCode(verifier), code.code_challenge)) return invalidGrant();
    if (params.has("scope")) return c.json({ error: "invalid_request" }, 400);
    if ((params.has("audience") || params.has("resource")) && requestAudience(server, params) !== code.audience) {
      return c.json({ error: "invalid_target" }, 400);
    }
    scopes = requestScopes(server, code.scope);
    audience = (JSON.parse(server.audiences) as string[]).includes(code.audience) ? code.audience : null;
    if (!scopes || !audience || !await userIsActive(c.env, code.user_id)) return invalidGrant();
  } else {
    scopes = requestScopes(server, params.get("scope"));
    if (!scopes || scopes.includes("openid")) return c.json({ error: "invalid_scope" }, 400);
    audience = requestAudience(server, params);
    if (!audience) return c.json({ error: "invalid_target" }, 400);
  }

  if (!await policyAllows(c.env, server.id, client.clientId, grant, code?.user_id ?? null)) {
    return grant === "authorization_code" ? invalidGrant() : c.json({ error: "unauthorized_client" }, 400);
  }
  const key = await signingKey(c.env, server);
  const user = code ? await userClaims(c.env, server, code.user_id, scopes) : null;
  if (code && !user) return invalidGrant();
  const now = Math.floor(Date.now() / 1000);
  const common = {
    iss: issuer(c.env, server.slug), sub: code?.user_id ?? client.clientId, iat: now,
    exp: now + server.access_token_ttl_seconds,
  };
  const accessClaims = {
    ...user?.custom, ...common, aud: audience, jti: crypto.randomUUID(), client_id: client.clientId, scp: scopes, gty: grant,
  };
  const accessToken = await jwt(key, server.signing_kid, "at+jwt", accessClaims);
  const response: JsonObject = { access_token: accessToken, token_type: "Bearer", expires_in: server.access_token_ttl_seconds, scope: scopes.join(" ") };
  let idClaims: JsonObject | undefined;
  if (code && scopes.includes("openid")) {
    const accessDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)));
    idClaims = {
      ...user?.custom, ...user?.profile, ...common, aud: client.clientId,
      ...(code.nonce === null ? {} : { nonce: code.nonce }), at_hash: base64Url(accessDigest.subarray(0, 16)),
    };
    response.id_token = await jwt(key, server.signing_kid, "JWT", idClaims);
  }

  if (code) {
    const consumedAt = new Date().toISOString();
    const redeemed = await c.env.DB.prepare(`UPDATE custom_auth_codes SET consumed_at = ? WHERE code_hash = ? AND server_id = ?
      AND client_id = ? AND consumed_at IS NULL AND expires_at > ?
      AND EXISTS (SELECT 1 FROM custom_authorization_servers WHERE id = ? AND enabled = 1 AND signing_kid = ? AND updated_at = ?)
      AND EXISTS (SELECT 1 FROM "oauthClient" WHERE clientId = ? AND disabled = 0)
      AND EXISTS (SELECT 1 FROM "user" WHERE id = ? AND COALESCE(banned, 0) = 0)
      AND EXISTS (${matchingPolicy})`)
      .bind(consumedAt, codeHash, server.id, client.clientId, consumedAt, server.id, server.signing_kid, server.updated_at,
        client.clientId, code.user_id, server.id, client.clientId, grant, code.user_id).run();
    if (!redeemed.meta.changes) return invalidGrant();
    await recordFirstAppAccess(c.env, { userId: code.user_id, protocol: "oidc", binding: client.clientId,
      path: c.req.path, startedAt, serverRequest: true });
    const subject = `oidc:${client.clientId}`;
    disclose(c.env, subject, code.user_id, "access_token", accessClaims);
    if (idClaims) disclose(c.env, subject, code.user_id, "id_token", idClaims);
    recordAppActivity(c.env, { subject, userId: code.user_id, kind: "issuance", method: "authorization_code", serverRequest: true });
  } else {
    const current = await c.env.DB.prepare(`SELECT 1 FROM custom_authorization_servers
      WHERE id = ? AND enabled = 1 AND signing_kid = ? AND updated_at = ?
      AND EXISTS (SELECT 1 FROM "oauthClient" WHERE clientId = ? AND disabled = 0)
      AND EXISTS (${matchingPolicy})`).bind(server.id, server.signing_kid, server.updated_at, client.clientId,
        server.id, client.clientId, grant, null).first();
    if (!current) return c.json({ error: "unauthorized_client" }, 400);
  }
  return c.json(response);
}

async function verifiedAccessClaims(env: Env, server: ServerRow, token: string): Promise<JsonObject | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) return null;
    const [headerPart, claimsPart, signaturePart] = parts;
    const header = asObject(JSON.parse(decoder.decode(decodeBase64Url(headerPart))));
    if (!header || header.alg !== "ES256" || header.typ !== "at+jwt" || typeof header.kid !== "string" || header.crit !== undefined) return null;
    const jwk = publishedKeys(server).find((key) => key.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, curve, false, ["verify"]);
    if (!await crypto.subtle.verify(signatureAlgorithm, key, decodeBase64Url(signaturePart), encoder.encode(`${headerPart}.${claimsPart}`))) return null;
    const claims = asObject(JSON.parse(decoder.decode(decodeBase64Url(claimsPart))));
    const now = Math.floor(Date.now() / 1000);
    if (!claims || claims.iss !== issuer(env, server.slug) || typeof claims.exp !== "number" || claims.exp <= now ||
        typeof claims.sub !== "string" || !(JSON.parse(server.audiences) as string[]).includes(claims.aud as string)) return null;
    return claims;
  } catch {
    return null;
  }
}

async function introspect(c: CasContext, server: ServerRow): Promise<Response> {
  const params = await formParams(c);
  if (!params || !params.has("token")) return c.json({ error: "invalid_request" }, 400);
  const recipient = await tokenClient(c, params, false);
  if (!recipient) return invalidClient(c);
  const claims = await verifiedAccessClaims(c.env, server, params.get("token")!);
  if (!claims || typeof claims.client_id !== "string" || !(await clientRegistration(c.env, claims.client_id))) return c.json({ active: false });
  if (claims.gty === "authorization_code" && typeof claims.sub === "string") {
    if (!await userIsActive(c.env, claims.sub)) return c.json({ active: false });
    disclose(c.env, `oidc:${recipient.clientId}`, claims.sub, "introspection", claims);
  }
  return c.json({ ...claims, active: true });
}

export const customAuthServerPublicRoutes = new Hono<Bindings>();
const publicSlug = ":serverSlug{(?!v1(?:/|$))[a-z0-9][a-z0-9-]{1,62}}";
const publicPath = `/oauth2/${publicSlug}`;

function publicRoute(handler: (c: CasContext, server: ServerRow) => Promise<Response> | Response, cors = false): Handler<Bindings> {
  return async (c, next) => {
    const slug = c.req.param("serverSlug");
    if (!validSlug(slug)) return next();
    c.header("Cache-Control", "no-store");
    if (cors) c.header("Access-Control-Allow-Origin", "*");
    const server = await loadServer(c.env, slug, true);
    return server ? handler(c, server) : notFound(c);
  };
}

const discovery = publicRoute((c, server) => {
  const iss = issuer(c.env, server.slug);
  return c.json({
    issuer: iss,
    authorization_endpoint: `${iss}/authorize`, token_endpoint: `${iss}/token`,
    jwks_uri: `${iss}/jwks`, introspection_endpoint: `${iss}/introspect`,
    scopes_supported: JSON.parse(server.scopes) as string[], code_challenge_methods_supported: ["S256"],
    response_types_supported: ["code"], response_modes_supported: ["query"], grant_types_supported: grants,
    authorization_response_iss_parameter_supported: true,
    subject_types_supported: ["public"], id_token_signing_alg_values_supported: ["ES256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
  });
}, true);

customAuthServerPublicRoutes.get(`${publicPath}/.well-known/openid-configuration`, discovery);
customAuthServerPublicRoutes.get(`/.well-known/oauth-authorization-server/oauth2/${publicSlug}`, discovery);
customAuthServerPublicRoutes.get(`${publicPath}/jwks`, publicRoute((c, server) => c.json({ keys: publishedKeys(server) }), true));
customAuthServerPublicRoutes.get(`${publicPath}/authorize`, publicRoute((c, server) => {
  c.header("Referrer-Policy", "no-referrer");
  return authorize(c, server);
}));
customAuthServerPublicRoutes.post(`${publicPath}/token`, publicRoute(token, true));
customAuthServerPublicRoutes.post(`${publicPath}/introspect`, publicRoute(introspect));
