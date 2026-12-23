import { afterEach, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import mod from "../../src/index";
import { generatePKCEPair, jwtVerify } from "../oidc/oidc-crypto";
import { createIdp, verifyAsServiceProvider } from "../saml/signature-verifier";
import { createTestD1 } from "../test-d1";

const origin = "http://127.0.0.1:8787";
const issuer = `${origin}/api/auth`;
const resource = "https://api.e2e.test/";
const password = "Readiness-7d9Kpw9zL2";
const tokenPath = "/api/auth/oauth2/token";
const scimToken = "scim-readiness-bearer-0123456789abcdef";
const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const databases: ReturnType<typeof createTestD1>[] = [];
afterEach(() => {
  for (const database of databases.splice(0)) database.sqlite.close();
});

type Edge = { asn: number; country: string };
type Options = { method?: string; body?: Record<string, unknown> | URLSearchParams; headers?: Record<string, string>; edge?: Edge };

function client(env: Env, cookie?: string) {
  return (path: string, options: Options = {}) => {
    const { body, edge } = options;
    const method = options.method ?? (body ? "POST" : "GET");
    const headers = new Headers(options.headers);
    if (cookie) headers.set("Cookie", cookie);
    if (body && !headers.has("Content-Type")) {
      headers.set("Content-Type", body instanceof URLSearchParams ? "application/x-www-form-urlencoded" : "application/json");
    }
    if (method !== "GET" && !headers.has("Origin")) headers.set("Origin", origin);
    const request = new Request(new URL(path, origin), {
      method, headers, redirect: "manual", body: body instanceof URLSearchParams ? body.toString() : JSON.stringify(body),
    });
    if (edge) Object.defineProperty(request, "cf", { value: edge });
    return mod.fetch(request, env, execution);
  };
}

type Client = ReturnType<typeof client>;

async function checked(response: Promise<Response>, status = 200) {
  const result = await response;
  expect(result.status).toBe(status);
  return result;
}

async function signIn(env: Env, email: string, edge?: Edge) {
  const response = await checked(client(env)("/api/auth/sign-in/email", { body: { email, password }, edge }));
  // Every cookie, as a browser keeps them: a short session needs its companion beside the token.
  const cookies = response.headers.getSetCookie().map((value) => value.split(";", 1)[0]!);
  expect(cookies.some((value) => value.split("=", 1)[0]!.endsWith("session_token"))).toBeTrue();
  return client(env, cookies.join("; "));
}

async function setup(extra: Partial<Env> = {}, edge?: Edge) {
  const database = createTestD1();
  databases.push(database);
  const env: Env = {
    DB: database.db, AUTH_BASE_URL: origin, AUTH_SECRET: crypto.randomUUID(),
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: crypto.randomUUID(),
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: crypto.randomUUID(),
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64"),
    ...extra,
  };
  const guest = client(env);
  await checked(guest("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } }));
  const email = "admin@e2e.test";
  const bootstrap = await checked(guest("/api/admin/bootstrap", {
    body: { email, name: "Administrator", username: "adminuser", password },
    headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
  }), 201);
  const { user } = await bootstrap.json() as { user: { id: string } };
  return { guest, admin: await signIn(env, email, edge), adminId: user.id, env };
}

async function registerOidc(admin: Client, slug: string, callback: string, options: Record<string, unknown>) {
  const response = await checked(admin("/api/admin/oidc-clients", {
    body: { name: slug, applicationType: "web", redirectUris: [callback], ...options },
  }), 201);
  const { client, clientSecret } = await response.json() as { client: { clientId: string }; clientSecret: string | null };
  await checked(admin("/api/admin/applications", { body: { name: slug, slug, protocol: "oidc", binding: client.clientId } }), 201);
  return { clientId: client.clientId, clientSecret, callback, path: `/api/admin/applications/${slug}` };
}

async function exchangeCode(browser: Client, guest: Client, rp: Awaited<ReturnType<typeof registerOidc>>, scope: string, audience?: string) {
  const { verifier, challenge } = await generatePKCEPair();
  const state = crypto.randomUUID();
  const nonce = crypto.randomUUID();
  const params = new URLSearchParams({ client_id: rp.clientId, redirect_uri: rp.callback, response_type: "code", scope,
    code_challenge_method: "S256", code_challenge: challenge, nonce, state });
  if (audience) params.set("resource", audience);
  const authorized = await checked(browser(`/api/auth/oauth2/authorize?${params}`), 302);
  const signed = new URL(authorized.headers.get("Location")!, origin).search.slice(1);
  const context = await checked(browser(`/api/consent/context?${signed}`));
  expect(await context.json()).toMatchObject({ allowed: true, scopes: scope.split(" ") });
  const consent = await checked(browser("/api/auth/oauth2/consent", { body: { oauth_query: signed, accept: true, scope, claims: {} } }));
  const redirect = new URL((await consent.json() as { url: string }).url);
  expect(redirect.origin + redirect.pathname).toBe(rp.callback);
  expect(redirect.searchParams.get("state")).toBe(state);
  const code = redirect.searchParams.get("code");
  expect(code).toBeTruthy();
  const body = new URLSearchParams({ grant_type: "authorization_code", client_id: rp.clientId, code: code!, code_verifier: verifier, redirect_uri: rp.callback });
  if (rp.clientSecret) body.set("client_secret", rp.clientSecret);
  if (audience) body.set("resource", audience);
  const token = await checked(guest(tokenPath, { body }));
  const tokens = await token.json() as { id_token: string; access_token: string; refresh_token?: string };
  return { ...tokens, nonce };
}

test("the admin integration and public OIDC discovery agree on issuer, endpoints, and supported features", async () => {
  const { admin, guest } = await setup();
  const rp = await registerOidc(admin, "discovery", "https://rp.e2e.test/callback", {});
  const integration = await (await checked(admin(`${rp.path}/integration`))).json() as { issuer: string; discoveryUrl: string };
  expect(integration).toMatchObject({ issuer, discoveryUrl: `${issuer}/.well-known/openid-configuration` });
  expect(await (await checked(guest(integration.discoveryUrl))).json()).toMatchObject({
    issuer: integration.issuer, jwks_uri: `${issuer}/jwks`,
    token_endpoint_auth_methods_supported: expect.arrayContaining(["none", "client_secret_post"]),
    claims_supported: expect.arrayContaining(["groups", "entitlements"]),
  });
});

test("an assigned group member obtains signed tokens and UserInfo claims, then loses refresh access on removal", async () => {
  const { env, guest, admin } = await setup({ OAUTH_RESOURCES: JSON.stringify([resource]) });
  const email = "member@e2e.test";
  const created = await checked(admin("/api/auth/admin/create-user", { body: { name: "Member", email, password } }));
  const { user } = await created.json() as { user: { id: string } };
  const member = await signIn(env, email);
  const groupName = "Engineering";
  const directory = "/api/admin/directory-groups";
  const groupResponse = await checked(admin(directory, { body: { name: groupName } }), 201);
  const { group } = await groupResponse.json() as { group: { id: string } };
  const members = `${directory}/${group.id}/members`;
  await checked(admin(members, { body: { userId: user.id } }), 201);
  const rp = await registerOidc(admin, "engineering", "https://rp.e2e.test/callback", {
    scopes: ["profile", "email", "groups"], grants: ["authorization_code", "refresh_token"],
    tokenEndpointAuthMethod: "client_secret_post", resources: [resource],
  });
  expect(rp.clientSecret).toBeTruthy();
  await checked(admin(`${rp.path}/assignment`, { method: "PUT", body: { mode: "groups", groups: [group.id] } }));
  await checked(admin(`${rp.path}/enable`, { method: "POST" }));
  const session = await checked(member("/api/auth/get-session"));
  expect(await session.json()).toMatchObject({ user: { id: user.id, role: "user" } });
  expect(session.headers.has("set-auth-jwt")).toBe(false);
  const management = await member("/api/auth/oauth2/create-client", { body: { client_name: "Member", redirect_uris: [rp.callback] } });
  expect([401, 404]).toContain(management.status);
  await checked(member(`/api/consent/context?client_id=${rp.clientId}`), 400);

  const tokens = await exchangeCode(member, guest, rp, "openid profile email groups offline_access", resource);
  const { keys } = await (await checked(guest("/api/auth/jwks"))).json() as { keys: (JsonWebKey & { kid: string })[] };
  const header = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[0]!, "base64url").toString());
  expect(header(tokens.id_token)).toMatchObject({ alg: "ES256", kid: expect.any(String) });
  expect(header(tokens.access_token)).toMatchObject({ alg: "ES256", typ: "at+jwt", kid: expect.any(String) });
  expect(await jwtVerify(tokens.id_token, keys)).toMatchObject({ iss: issuer, aud: rp.clientId, sub: user.id, nonce: tokens.nonce, groups: [groupName] });
  expect(await jwtVerify(tokens.access_token, keys)).toMatchObject({ iss: issuer, sub: user.id, aud: expect.arrayContaining([resource]) });
  const info = await checked(guest("/api/auth/oauth2/userinfo", { headers: { Authorization: `Bearer ${tokens.access_token}` } }));
  expect(await info.json()).toMatchObject({ sub: user.id, groups: [groupName] });

  expect(tokens.refresh_token).toBeTruthy();
  await checked(admin(`${members}/${user.id}`, { method: "DELETE" }));
  for (const [grant, error] of [[" refresh_token ", "invalid_request"], ["refresh_token", "invalid_grant"]] as const) {
    const body = new URLSearchParams({ grant_type: grant, client_id: rp.clientId, client_secret: rp.clientSecret!, refresh_token: tokens.refresh_token! });
    expect(await (await checked(guest(tokenPath, { body }), 400)).json()).toMatchObject({ error });
  }
});

test("the public SPA receives CORS and its registered logout redirect ends the original session", async () => {
  const { admin, guest, adminId } = await setup();
  const spa = "https://spa.e2e.test";
  const logoutUri = `${spa}/signed-out`;
  const rp = await registerOidc(admin, "spa", `${spa}/callback`, { applicationType: "spa", postLogoutRedirectUris: [logoutUri] });
  await checked(admin(`${rp.path}/enable`, { method: "POST" }));
  const preflight = (from: string) => guest(tokenPath, { method: "OPTIONS", headers: { Origin: from, "Access-Control-Request-Method": "POST" } });
  expect((await checked(preflight(spa), 204)).headers.get("Access-Control-Allow-Origin")).toBe(spa);
  expect((await preflight("https://evil.test")).headers.has("Access-Control-Allow-Origin")).toBe(false);
  const { id_token } = await exchangeCode(admin, guest, rp, "openid profile email");
  const params = new URLSearchParams({ id_token_hint: id_token, post_logout_redirect_uri: logoutUri, state: "bye" });
  expect(await (await checked(admin("/api/auth/get-session"))).json()).toMatchObject({ user: { id: adminId } });
  const logout = await checked(guest(`/api/auth/oauth2/end-session?${params}`), 302);
  expect(logout.headers.get("Location")).toBe(`${logoutUri}?state=bye`);
  expect(await (await checked(admin("/api/auth/get-session"))).json()).toBeNull();
});

test("a signed external SAML request survives the login redirect and returns a verifiable assertion", async () => {
  const [idp, sp] = await Promise.all([createIdp(), createIdp()]);
  const { admin, guest } = await setup({ SAML_IDP_ENTITY_ID: `${origin}/saml/metadata`,
    SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate, SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem });
  const entityId = "https://sp.e2e.test/metadata";
  const acsUrl = "https://sp.e2e.test/acs";
  const created = await checked(admin("/api/admin/saml-service-providers", { body: { entityId, acsUrl, signingCertificate: sp.signing.certificate } }), 201);
  const { provider } = await created.json() as { provider: { id: string } };
  await checked(admin(`/api/admin/saml-service-providers/${provider.id}/enable`, { method: "POST" }));
  const metadata = await (await checked(guest("/saml/metadata"))).text();
  for (const binding of ["HTTP-Redirect", "HTTP-POST"]) expect(metadata).toContain(`Binding="urn:oasis:names:tc:SAML:2.0:bindings:${binding}"`);
  const certificate = /<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/.exec(metadata)![1]!;

  const requestId = `_${crypto.randomUUID()}`;
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${requestId}" IssueInstant="${new Date().toISOString()}"
    Version="2.0" Destination="${origin}/saml/sso" AssertionConsumerServiceURL="${acsUrl}"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
    <saml:Issuer>${entityId}</saml:Issuer>
    <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>
    </samlp:AuthnRequest>`;
  const compressed = new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  const query = new URLSearchParams({ SAMLRequest: Buffer.from(await new Response(compressed).arrayBuffer()).toString("base64"),
    RelayState: crypto.randomUUID(), SigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" });
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", sp.signing.privateKey, new TextEncoder().encode(query.toString()));
  query.set("Signature", Buffer.from(signature).toString("base64"));
  const path = `/saml/sso?${query}`;
  expect(path.length).toBeGreaterThan(900);
  const redirect = new URL((await checked(guest(path), 302)).headers.get("Location")!);
  expect(redirect.origin + redirect.pathname).toBe(`${origin}/auth/login`);
  expect(redirect.searchParams.get("redirect")).toBe(path);
  const html = await (await checked(admin(redirect.searchParams.get("redirect")!))).text();
  expect(html).toContain(`action="${acsUrl}"`);
  const assertion = Buffer.from(/name="SAMLResponse" value="([^"]+)"/.exec(html)![1]!, "base64").toString();
  expect(assertion).toContain(`InResponseTo="${requestId}"`);
  expect(verifyAsServiceProvider(assertion, `-----BEGIN CERTIFICATE-----\n${certificate}\n-----END CERTIFICATE-----`).accepted).toBe(true);
});

test("admin requests enforce the network and country captured at sign-in", async () => {
  const edge = { asn: 64496, country: "US" };
  const { admin } = await setup({ SESSION_BINDING_MODE: "enforce", SESSION_BINDING_NETWORK: "asn", SESSION_BINDING_GEOIP: "country" }, edge);
  const path = "/api/admin/applications";
  await checked(admin(path, { edge }));
  const denied = await checked(admin(path, { edge: { asn: 64497, country: "CA" } }), 401);
  expect(await denied.json()).toMatchObject({ error: "Session was terminated because the network or location changed" });
  await checked(admin(path, { edge }), 401);
});

test("inbound SCIM challenges callers, validates filters, manages groups, and protects administrators", async () => {
  const { guest, adminId } = await setup({ ENABLE_INBOUND_SCIM: "true", INBOUND_SCIM_BEARER_TOKEN: scimToken });
  const headers = { Authorization: `Bearer ${scimToken}`, "Content-Type": "application/scim+json" };
  const users = "/scim/v2/Users";
  const groups = "/scim/v2/Groups";
  expect((await checked(guest(users), 401)).headers.get("WWW-Authenticate")).toBe('Bearer realm="scim"');
  const filter = new URLSearchParams({ filter: 'externalId eq "x"' });
  expect(await (await checked(guest(`${users}?${filter}`, { headers }), 400)).json()).toMatchObject({ scimType: "invalidFilter" });
  await checked(guest(`${users}/${adminId}`, { method: "PUT", headers, body: { userName: "admin@e2e.test", name: { formatted: "Changed" } } }), 403);
  const created = await checked(guest(groups, { headers, body: { displayName: "Platform" } }), 201);
  const { id } = await created.json() as { id: string };
  const group = `${groups}/${id}`;
  expect(await (await checked(guest(group, { headers }))).json()).toMatchObject({ id, displayName: "Platform" });
  await checked(guest(group, { method: "PATCH", headers, body: {
    schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    Operations: [{ op: "replace", path: "displayName", value: "Engineering" }],
  } }));
  expect(await (await checked(guest(group, { headers }))).json()).toMatchObject({ id, displayName: "Engineering" });
  await checked(guest(group, { method: "DELETE", headers }), 204);
  await checked(guest(group, { headers }), 404);
});

test("outbound SCIM preserves the configured path and rejects a link-local destination", async () => {
  const { admin } = await setup();
  const rp = await registerOidc(admin, "provisioning", "https://rp.e2e.test/callback", {});
  const path = `${rp.path}/provisioning`;
  const baseUrl = "https://scim.e2e.test/scim/v2";
  const configure = (url: string) => admin(path, { method: "PUT", body: { baseUrl: url, enabled: true, bearerToken: scimToken } });
  await checked(configure(baseUrl));
  await checked(configure("https://169.254.169.254/scim/v2"), 400);
  expect(await (await checked(admin(path))).json()).toMatchObject({ baseUrl, tokenSet: true, enabled: true });
});
