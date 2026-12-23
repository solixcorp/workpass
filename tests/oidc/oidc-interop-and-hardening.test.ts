import { expect, test } from "bun:test";
import { safePath } from "../../src/auth/workpass-routes";
import { generatePKCEPair, jwtVerify } from "./oidc-crypto";
import { ORIGIN, PASSWORD, startApp } from "./oidc-harness";

const RP = "https://spa.example.test";
const callback = `${RP}/callback`;
const logoutUri = `${RP}/signed-out?from=workpass`;
const form = { "Content-Type": "application/x-www-form-urlencoded" };
const tokenPath = "/api/auth/oauth2/token";
const endSession = "/api/auth/oauth2/end-session";
const api = "https://api.example.test";
const issuer = `${ORIGIN}/api/auth`;
type App = Awaited<ReturnType<typeof startApp>>;

test("rejects padded grants and unauthenticated refresh spam without recording audits", async () => {
  const { call, sqlite } = await startApp();
  const count = () => sqlite.query("SELECT count(*) AS n FROM audit_events").get();
  const before = count();
  for (const grant_type of [" refresh_token ", "refresh_token", "refresh_token"]) {
    const response = await call(tokenPath, new URLSearchParams({ grant_type, refresh_token: crypto.randomUUID() }).toString(), form);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: grant_type.startsWith(" ") ? "invalid_request" : "invalid_grant" });
  }
  expect(count()).toEqual(before);
});

test("a normal session gets no JWT header or provider client management", async () => {
  const { call, sqlite } = await startApp();
  sqlite.exec(`INSERT INTO user (id, name, email, emailVerified, createdAt, updatedAt, role)
    VALUES ('member', 'Member', 'member@example.test', 1, 1, 1, 'user');
    UPDATE session SET userId = 'member'`);
  const session = await call("/api/auth/get-session");
  expect(await session.json()).toMatchObject({ user: { role: "user" } });
  expect(session.headers.has("set-auth-jwt")).toBe(false);
  const create = await call("/api/auth/oauth2/create-client", { client_name: "Unexpected", redirect_uris: [callback] });
  expect([401, 404]).toContain(create.status);
});

test("discovery and JWKS are public for GET, HEAD and preflight", async () => {
  const { call } = await startApp();
  for (const path of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/api/auth",
    "/api/auth/.well-known/openid-configuration", "/api/auth/.well-known/oauth-authorization-server", "/api/auth/jwks"]) {
    for (const method of ["GET", "HEAD", "OPTIONS"]) {
      const response = await call(path, undefined, { Origin: RP }, method);
      expect(response.status).toBe(method === "OPTIONS" ? 204 : 200);
      expect(response.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(response.headers.get("Access-Control-Allow-Methods")).toBe("GET, HEAD, OPTIONS");
      expect(response.headers.get("Access-Control-Allow-Headers")).toBe("Content-Type, Authorization");
      if (method === "GET" && !path.endsWith("/jwks")) {
        expect(await response.json()).toMatchObject({ issuer, claims_supported: expect.arrayContaining(["email", "groups", "sid"]),
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"] });
      }
    }
  }
});

test("only enabled public redirect origins get token, UserInfo and revocation CORS", async () => {
  const { call, makeApp, sqlite } = await startApp();
  const { clientId } = await makeApp("spa", callback, { applicationType: "spa" });
  await makeApp("web", "https://web.example.test/cb");
  for (const path of [tokenPath, "/api/auth/oauth2/userinfo", "/api/auth/oauth2/revoke"]) {
    const preflight = (Origin: string) => call(path, undefined, { Origin }, "OPTIONS");
    const ok = await preflight(RP);
    expect(ok.status).toBe(204);
    expect(ok.headers.get("Access-Control-Allow-Origin")).toBe(RP);
    expect(ok.headers.get("Access-Control-Allow-Headers")).toBe("Authorization, Content-Type, DPoP");
    expect(ok.headers.get("Access-Control-Allow-Methods")).toBe("GET, POST, OPTIONS");
    for (const origin of ["https://web.example.test", `${RP}.evil.test`, "null"]) {
      expect((await preflight(origin)).headers.has("Access-Control-Allow-Origin")).toBe(false);
    }
    const response = await call(path, path.endsWith("userinfo") ? undefined : `client_id=${clientId}&token=absent&grant_type=authorization_code`,
      { ...form, Origin: RP });
    expect(response.status).not.toBe(403);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe(RP);
    expect(response.headers.get("Vary")).toContain("Origin");
    expect(response.headers.has("Access-Control-Allow-Credentials")).toBe(false);
  }
  sqlite.query("UPDATE oauthClient SET disabled = 1 WHERE clientId = ?").run(clientId);
  expect((await call(tokenPath, undefined, { Origin: RP }, "OPTIONS")).headers.has("Access-Control-Allow-Origin")).toBe(false);
});

async function authorize(app: App, clientId: string, clientSecret?: string, resource?: string, scope = "openid profile email") {
  const pkce = await generatePKCEPair();
  const params = new URLSearchParams({ client_id: clientId, redirect_uri: callback, response_type: "code", scope,
    code_challenge: pkce.challenge, code_challenge_method: "S256", state: "authorize", nonce: "nonce" });
  if (resource) params.set("resource", resource);
  const authorize = await app.call(`/api/auth/oauth2/authorize?${params}`);
  expect(authorize.status).toBe(302);
  const signed = new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1);
  const context = await app.call(`/api/consent/context?${signed}`);
  expect(await context.json()).toMatchObject({ allowed: true, scopes: scope.split(" ") });
  expect((await app.call(`/api/consent/context?${signed}&scope=phone`)).status).toBe(400);
  const consent = await app.call("/api/auth/oauth2/consent", { oauth_query: signed, accept: true, scope, claims: {} });
  expect(consent.status).toBe(200);
  const code = new URL((await consent.json() as { url: string }).url).searchParams.get("code")!;
  const body = new URLSearchParams({ client_id: clientId, grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: pkce.verifier });
  if (clientSecret) body.set("client_secret", clientSecret);
  if (resource) body.set("resource", resource);
  const token = await app.call(tokenPath, body.toString(), { ...form, Origin: clientSecret ? ORIGIN : RP });
  expect(token.status).toBe(200);
  return await token.json() as { id_token: string; access_token: string; refresh_token?: string };
}

test("removing the application denies a real refresh and records the owning user once", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("offline", callback, { applicationType: "spa", grants: ["authorization_code", "refresh_token"] });
  const { refresh_token } = await authorize(app, clientId, undefined, undefined, "openid offline_access");
  expect(refresh_token).toBeTruthy();
  app.sqlite.query("DELETE FROM applications WHERE binding = ?").run(clientId);
  const response = await app.call(tokenPath, new URLSearchParams({ grant_type: "refresh_token", client_id: clientId,
    refresh_token: refresh_token! }).toString(), { ...form, Origin: RP });
  expect(response.status).toBe(400);
  expect(await response.json()).toMatchObject({ error: "invalid_grant" });
  expect(app.sqlite.query("SELECT actor_user_id FROM audit_events WHERE event_type = 'authorization.refresh_denied'").all())
    .toEqual([{ actor_user_id: app.adminId }]);
});

for (const method of ["GET", "POST"]) test(`${method} RP logout verifies a local ID token, checks redirect and removes only its session`, async () => {
  const app = await startApp();
  const { call, sqlite, jar } = app;
  const { clientId } = await app.makeApp("logout", callback, { applicationType: "spa", postLogoutRedirectUris: [logoutUri] });
  expect((await call(`/api/consent/context?client_id=${clientId}&scope=openid`)).status).toBe(400);
  const { id_token } = await authorize(app, clientId);
  const logout = (hint: string, uri: string) => {
    const params = new URLSearchParams({ id_token_hint: hint, post_logout_redirect_uri: uri, state: "a&b" }).toString();
    return method === "POST" ? call(endSession, params, { ...form, Origin: RP }) : call(`${endSession}?${params}`);
  };
  const sessions = () => sqlite.query("SELECT id FROM session").all();
  expect((await logout(`${id_token}x`, logoutUri)).status).toBe(401);
  expect((await logout(id_token, `${logoutUri}&unregistered=true`)).status).toBe(400);
  expect(sessions()).toHaveLength(1);
  if (method === "GET") jar.clear();
  const result = await logout(id_token, logoutUri);
  expect([302, 303]).toContain(result.status);
  expect(result.headers.get("location")).toBe(`${logoutUri}&state=a%26b`);
  expect(sessions()).toHaveLength(0);
  expect(result.headers.getSetCookie().some((cookie) => cookie.includes("session_token=;"))).toBe(method === "POST");
  expect(sqlite.query("SELECT id FROM oauthAccessToken WHERE revoked IS NULL").all()).toHaveLength(0);
});

test("a valid logout hint cannot clear a different browser session", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("logout", callback, { applicationType: "spa" });
  const { id_token } = await authorize(app, clientId);
  app.jar.clear();
  expect((await app.call("/api/auth/sign-in/username", { username: "handoff", password: PASSWORD })).status).toBe(200);
  const result = await app.call(endSession, { id_token_hint: id_token }, { Origin: RP });
  expect(result.headers.get("location")).toBe(`${ORIGIN}/logged-out`);
  expect(result.headers.getSetCookie()).toEqual([]);
  expect(await (await app.call("/api/auth/get-session")).json()).toMatchObject({ user: { id: app.adminId } });
  expect(app.sqlite.query("SELECT id FROM session").all()).toHaveLength(1);
});

test("cookie-less RP logout sends a signed back-channel notification without fetching JWKS", async () => {
  const app = await startApp();
  const uri = `${RP}/backchannel`;
  app.sqlite.query("INSERT INTO oidc_logout_uri_approvals (uri) VALUES (?)").run(uri);
  const { clientId } = await app.makeApp("notify", callback, { applicationType: "spa", backchannelLogoutUri: uri, backchannelLogoutSessionRequired: true });
  const { id_token } = await authorize(app, clientId);
  app.jar.clear();
  const original = globalThis.fetch;
  const destinations: string[] = [];
  let notification = "";
  try {
    globalThis.fetch = (async (input, init) => {
      destinations.push(String(input));
      notification = new URLSearchParams(String(init?.body)).get("logout_token") ?? "";
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    expect((await app.call(`${endSession}?id_token_hint=${id_token}`)).status).toBe(302);
  } finally { globalThis.fetch = original; }
  expect(destinations).toEqual([uri]);
  const { keys } = await (await app.call("/api/auth/jwks")).json() as { keys: JsonWebKey[] };
  expect(await jwtVerify(notification, keys)).toMatchObject({ iss: issuer, aud: clientId, sub: app.adminId,
    events: { "http://schemas.openid.net/event/backchannel-logout": {} } });
});

test("confidential clients expose the issuer and sync only registered resources, including service JWT issuance", async () => {
  const { call, makeApp, sqlite } = await startApp({ OAUTH_RESOURCES: JSON.stringify([api]) });
  const { clientId, clientSecret } = await makeApp("batch", callback, { applicationType: "service", redirectUris: [],
    scopes: ["reports.read"], tokenEndpointAuthMethod: "client_secret_post", resources: [api] });
  const integration = await call("/api/admin/applications/batch/integration");
  expect(await integration.json()).toMatchObject({ issuer, discoveryUrl: `${issuer}/.well-known/openid-configuration`,
    oidc: { tokenEndpointAuthMethod: "client_secret_post", resources: [api], scopes: ["reports.read"] } });
  const request = () => call(tokenPath, new URLSearchParams({ grant_type: "client_credentials", client_id: clientId,
    client_secret: clientSecret!, scope: "reports.read", resource: api }).toString(), form);
  const token = await request();
  expect(token.status).toBe(200);
  const { access_token } = await token.json() as { access_token: string };
  expect(JSON.parse(Buffer.from(access_token.split(".")[0]!, "base64url").toString())).toMatchObject({ typ: "at+jwt", alg: "ES256" });
  const patch = (body: unknown) => call(`/api/admin/oidc-clients/${clientId}`, body, {}, "PATCH");
  expect((await patch({ resources: ["https://unknown.example.test"] })).status).toBe(400);
  const links = () => sqlite.query("SELECT resourceId FROM oauthClientResource WHERE clientId = ?").all(clientId);
  expect(links()).toEqual([{ resourceId: api }]);
  expect((await patch({ resources: [] })).status).toBe(200);
  expect(links()).toEqual([]);
  expect((await request()).status).toBe(400);
  expect(await (await patch({ resources: [api], tokenEndpointAuthMethod: "client_secret_basic" })).json())
    .toMatchObject({ client: { resources: [api], tokenEndpointAuthMethod: "client_secret_basic" } });
});

test("long signed SSO targets survive, but controls, overlong paths and network paths do not", () => {
  const path = `/saml/sso?SAMLRequest=${"a".repeat(1000)}`;
  expect(safePath(path)).toBe(path);
  for (const bad of ["//evil", "/\\evil", "/\nevil", "/\u007fevil", "/\u0000evil", `/${"x".repeat(2048)}`]) expect(safePath(bad)).toBe("/");
});

test("web clients with resource links can exchange a session-bound token only with the operator allowlist", async () => {
  const target = `${api}/delegated`;
  const app = await startApp({ ENABLE_TOKEN_EXCHANGE: "true", OAUTH_RESOURCES: JSON.stringify([
    { identifier: api, accessTokenTtl: 600 }, { identifier: target, accessTokenTtl: 120 },
  ]) });
  const { clientId, clientSecret } = await app.makeApp("exchange", callback, {
    tokenEndpointAuthMethod: "client_secret_post", resources: [api, target],
  });
  const { access_token } = await authorize(app, clientId, clientSecret, api);
  const exchange = () => app.call(tokenPath, new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", client_id: clientId, client_secret: clientSecret!,
    resource: target, scope: "profile", subject_token: access_token, subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
  }).toString(), form);
  expect((await exchange()).status).toBe(400);
  app.env.TOKEN_EXCHANGE_ALLOWED_RESOURCES = JSON.stringify({ [clientId]: [target] });
  const result = await exchange();
  expect(result.status).toBe(200);
  expect(await result.json()).toMatchObject({ issued_token_type: "urn:ietf:params:oauth:token-type:access_token" });
});

test("RS256 resource pinning leaves ES256 as the default ID token signature", async () => {
  const app = await startApp({ OAUTH_RESOURCES: JSON.stringify([{ identifier: api, signingAlgorithm: "RS256" }]) });
  const { clientId, clientSecret } = await app.makeApp("rsa", callback, { tokenEndpointAuthMethod: "client_secret_post", resources: [api] });
  const { access_token, id_token } = await authorize(app, clientId, clientSecret, api);
  const header = (token: string) => JSON.parse(Buffer.from(token.split(".")[0]!, "base64url").toString());
  expect(header(access_token)).toMatchObject({ alg: "RS256", typ: "at+jwt" });
  expect(header(id_token)).toMatchObject({ alg: "ES256" });
});

test("WorkPass checks the signed cookie before redeeming a code and binds the ID token nonce", async () => {
  const { call, jar } = await startApp();
  const path = `/saml/sso?SAMLRequest=${"a".repeat(1000)}`;
  const start = async (changeNonce: boolean) => {
    const login = await call(`/auth/login?redirect=${encodeURIComponent(path)}`);
    const url = new URL(login.headers.get("location")!);
    const cookie = jar.get("wp_oauth")!;
    expect(cookie).toMatch(/^[\w-]+\.[\w-]{43}$/);
    expect(JSON.parse(Buffer.from(cookie.split(".")[0]!, "base64url").toString()).n).toBe(url.searchParams.get("nonce"));
    if (changeNonce) url.searchParams.set("nonce", "substituted");
    const redirect = new URL((await call(url.href)).headers.get("location")!);
    expect(redirect.pathname).toBe("/enduser/callback");
    return redirect.href;
  };
  const valid = await start(false);
  const cookie = jar.get("wp_oauth")!;
  jar.set("wp_oauth", cookie.replace(/\.(.)/, (_, first) => first === "a" ? ".b" : ".a"));
  expect((await call(valid)).headers.get("location")).toBe(`${ORIGIN}/login?error=oauth`);
  jar.set("wp_oauth", cookie);
  expect((await call(valid)).headers.get("location")).toBe(`${ORIGIN}${path}`);
  expect((await call(await start(true))).headers.get("location")).toBe(`${ORIGIN}/login?error=oauth`);
});
