import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import { workpassRoutes } from "../../src/auth/workpass-routes";
import { cleanupCustomAuthCodes, ensureCustomAuthServersSchema } from "../../src/cas/schema";
import { customAuthServerAdminRoutes, customAuthServerPublicRoutes } from "../../src/cas/server";
import type { Env } from "../../src/env";
import { generatePKCEPair, jwtVerify } from "./oidc-crypto";
import { ORIGIN, PASSWORD, startApp } from "./oidc-harness";
import { auditRequestContext } from "../../src/audit/request-context";
import { openDisclosure } from "../../src/applications/disclosures";

const router = new Hono<{ Bindings: Env }>();
router.route("/api/admin", customAuthServerAdminRoutes);
router.route("/", customAuthServerPublicRoutes);
router.route("/", workpassRoutes);

const adminPath = "/api/admin/authorization-servers";
const callback = "https://payments.client.test/callback?existing=1";
const payments = "/oauth2/payments-api";
const partner = "/oauth2/partner-api";
const audience = "https://api.example.test/payments";
const partnerAudience = "https://partner.example.test";
const groupId = "payments-team";
const discovery = "/.well-known/openid-configuration";
const serverInput = {
  name: "Payments API", slug: "payments-api", audiences: [audience], scopes: ["openid", "email", "payments:read"],
  accessTokenTtlSeconds: 900,
  claimRules: [
    { name: "login_email", source: "email" },
    { name: "display_name", source: "name" },
    { name: "teams", source: "groups" },
    { name: "department", source: "attribute", attribute: "dept", scope: "payments:read" },
  ],
};

type Jwk = JsonWebKey & { kid: string };
type TokenResponse = { access_token: string; id_token?: string; expires_in: number; scope: string };
type Client = { clientId: string; clientSecret?: string };
let fixture: Awaited<ReturnType<typeof startApp>>;
let cookie: string;
let browserClient: Client;
let publicClient: Client;
let service: Client;
let servicePost: Client;

function request(path: string, init: RequestInit = {}, overrides: Partial<Env> = {}) {
  return router.fetch(new Request(`${ORIGIN}${path}`, init), { ...fixture.env, ...overrides });
}

function admin(path: string, method = "GET", input?: unknown, overrides?: Partial<Env>) {
  return request(`${adminPath}${path}`, {
    method, headers: { cookie, origin: ORIGIN, "content-type": "application/json" },
    ...(input === undefined ? {} : { body: JSON.stringify(input) }),
  }, overrides);
}

function form(path: string, fields: Record<string, string>, client?: Client, overrides?: Partial<Env>) {
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
  if (client?.clientSecret) headers.authorization = `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}`;
  return request(path, { method: "POST", headers, body: new URLSearchParams(fields) }, overrides);
}

async function json<T>(response: Response, status = 200): Promise<T> {
  const data = await response.json();
  expect({ status: response.status, error: (data as { error?: unknown }).error }).toEqual({ status, error: undefined });
  return data as T;
}

async function jwks(path: string) {
  const response = await request(`${path}/jwks`);
  expect(response.headers.get("access-control-allow-origin")).toBe("*");
  const { keys } = await json<{ keys: Jwk[] }>(response);
  expect(keys.every((key) => key.kty === "EC" && key.crv === "P-256" && key.d === undefined)).toBe(true);
  return keys;
}

function claims(token: string, part = 1) {
  const value = token.split(".")[part].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(value), (byte) => byte.charCodeAt(0))));
}

function policy(slug: string, clientIds: string[], grant: string, groups: string[] = []) {
  return admin(`/${slug}/policies`, "POST", {
    name: `${grant} policy`, allowedClientIds: clientIds, allowedGroupIds: groups, allowedGrants: [grant],
  });
}

async function authorization(client = browserClient, changes: Record<string, string> = {}) {
  const pkce = await generatePKCEPair();
  const params = new URLSearchParams({
    client_id: client.clientId, redirect_uri: callback, scope: "openid email payments:read", response_type: "code",
    code_challenge: pkce.challenge, code_challenge_method: "S256", state: "client-state", nonce: "client-nonce", ...changes,
  });
  return { path: `${payments}/authorize?${params}`, pkce };
}

async function authorizeAndGetCode(client = browserClient, sessionCookie = cookie) {
  const { path, pkce } = await authorization(client);
  const response = await request(path, { headers: { cookie: sessionCookie } });
  expect(response.status).toBe(302);
  const redirect = new URL(response.headers.get("location")!);
  expect(redirect.origin + redirect.pathname).toBe(callback.split("?")[0]);
  expect(redirect.searchParams.get("existing")).toBe("1");
  expect(redirect.searchParams.get("state")).toBe("client-state");
  expect(redirect.searchParams.get("iss")).toBe(`${ORIGIN}${payments}`);
  const code = redirect.searchParams.get("code");
  expect(code).toBeTruthy();
  return { grant_type: "authorization_code", code: code!, redirect_uri: callback, code_verifier: pkce.verifier };
}

beforeAll(async () => {
  fixture = await startApp();
  cookie = [...fixture.jar.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
  await ensureCustomAuthServersSchema(fixture.env);
  await ensureCustomAuthServersSchema(fixture.env);
  browserClient = await fixture.makeApp("payments-browser", callback, { tokenEndpointAuthMethod: "client_secret_post" });
  publicClient = await fixture.makeApp("payments-public", callback, { applicationType: "spa" });
  async function createService(name: string, method: string) {
    const response = await fixture.call("/api/admin/oidc-clients", { name, applicationType: "service", scopes: ["payments:read"], tokenEndpointAuthMethod: method });
    const created = await json<{ client: { clientId: string }; clientSecret: string }>(response, 201);
    fixture.sqlite.query('UPDATE "oauthClient" SET disabled = 0 WHERE clientId = ?').run(created.client.clientId);
    return { clientId: created.client.clientId, clientSecret: created.clientSecret };
  }
  service = await createService("Payments worker", "client_secret_basic");
  servicePost = await createService("Partner worker", "client_secret_post");
  await json(await admin("", "POST", serverInput), 201);
  await json(await admin("", "POST", {
    name: "Partner API", slug: "partner-api", audiences: [partnerAudience], scopes: ["payments:read"],
  }, { AEAD_SEALING_KEY: undefined }), 201);
  const at = new Date().toISOString();
  fixture.sqlite.query("INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
    .run(groupId, "Payments team", fixture.adminId, at, at);
  fixture.sqlite.query("INSERT INTO object_attributes (object_type, object_id, attributes, updated_at) VALUES ('user', ?, ?, ?)")
    .run(fixture.adminId, JSON.stringify({ dept: "finance" }), at);
  await json(await policy("payments-api", [browserClient.clientId, publicClient.clientId], "authorization_code", [groupId]), 201);
  await json(await policy("payments-api", [service.clientId], "client_credentials"), 201);
  await json(await policy("partner-api", [servicePost.clientId], "client_credentials"), 201);
});

afterAll(() => fixture?.sqlite.close());

describe("custom authorization servers", () => {
  test("serve separate discovery documents and publish distinct public keys", async () => {
    const list = await json<{ servers: Array<{ slug: string; issuer: string }> }>(await admin(""));
    expect(list.servers.map((server) => server.issuer).sort()).toEqual([`${ORIGIN}${partner}`, `${ORIGIN}${payments}`]);
    expect(JSON.stringify(list)).not.toContain("private_jwk");
    for (const path of [payments, partner]) {
      const response = await request(`${path}${discovery}`);
      expect(response.headers.get("access-control-allow-origin")).toBe("*");
      const metadata = await json<Record<string, unknown>>(response);
      expect(metadata).toMatchObject({
        issuer: `${ORIGIN}${path}`, authorization_endpoint: `${ORIGIN}${path}/authorize`, token_endpoint: `${ORIGIN}${path}/token`,
        jwks_uri: `${ORIGIN}${path}/jwks`, introspection_endpoint: `${ORIGIN}${path}/introspect`, code_challenge_methods_supported: ["S256"],
      });
      expect(await json(await request(`/.well-known/oauth-authorization-server${path}`))).toEqual(metadata);
    }
    const [paymentsKey] = await jwks(payments);
    const [partnerKey] = await jwks(partner);
    expect(paymentsKey.kid).not.toBe(partnerKey.kid);
    expect(paymentsKey.x).not.toBe(partnerKey.x);
    const keysAtRest = fixture.sqlite.query("SELECT slug, private_jwk_encrypted FROM custom_authorization_servers ORDER BY slug")
      .all() as Array<{ slug: string; private_jwk_encrypted: string }>;
    expect(keysAtRest[0].private_jwk_encrypted).toStartWith("hkdf1.");
    expect(keysAtRest[1].private_jwk_encrypted).toMatch(/^v[12]\./);
  });

  test("checks redirect URI, S256 and group membership before issuing a code and redeems it exactly once", async () => {
    const { path } = await authorization();
    const signIn = await request(path);
    expect(signIn.status).toBe(302);
    const login = new URL(signIn.headers.get("location")!, ORIGIN);
    expect(login.pathname).toBe("/auth/login");
    expect(login.searchParams.get("redirect")).toBe(path);
    const nonmember = await request(path, { headers: { cookie } });
    expect(new URL(nonmember.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
    const wrongRedirect = await authorization(browserClient, { redirect_uri: "https://unregistered.example.test" });
    expect((await request(wrongRedirect.path, { headers: { cookie } })).status).toBe(400);
    const plain = await authorization(browserClient, { code_challenge_method: "plain" });
    expect(new URL((await request(plain.path, { headers: { cookie } })).headers.get("location")!).searchParams.get("error")).toBe("invalid_request");

    const addMember = () => fixture.sqlite.query("INSERT INTO directory_group_members VALUES (?, ?, ?, ?)")
      .run(groupId, fixture.adminId, fixture.adminId, new Date().toISOString());
    const removeMember = () => fixture.sqlite.query("DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ?").run(groupId, fixture.adminId);
    addMember();
    try {
      const code = await authorizeAndGetCode();
      const fields = { ...code, client_id: browserClient.clientId, client_secret: browserClient.clientSecret! };
      expect((await form(`${payments}/token`, { ...fields, code_verifier: (await generatePKCEPair()).verifier })).status).toBe(400);
      expect((await form(`${partner}/token`, fields)).status).toBe(400);
      removeMember();
      expect((await form(`${payments}/token`, fields)).status).toBe(400);
      addMember();
      const pending: Promise<unknown>[] = [];
      const attempts = await auditRequestContext.run({ ip: null, geo: null, waitUntil: (work) => { pending.push(work); } },
        () => Promise.all([form(`${payments}/token`, fields), form(`${payments}/token`, fields)]));
      for (const work of pending) await work;
      expect(attempts.map(({ status }) => status).sort()).toEqual([200, 400]);
      const response = attempts.find(({ status }) => status === 200)!;
      expect(response.headers.get("cache-control")).toBe("no-store");
      const result = await json<TokenResponse>(response);
      const keys = await jwks(payments);
      expect(claims(result.access_token, 0)).toMatchObject({ typ: "at+jwt", alg: "ES256" });
      expect(await jwtVerify(result.access_token, keys)).toMatchObject({ iss: `${ORIGIN}${payments}`, aud: audience, sub: fixture.adminId });
      expect(claims(result.access_token)).toMatchObject({ scp: ["openid", "email", "payments:read"], login_email: "admin@handoff.test", display_name: "Admin", teams: ["Payments team"], department: "finance" });
      const row = fixture.sqlite.query(`SELECT subject, user_id AS userId, channel, digest, sealed_values AS sealedValues
        FROM app_disclosures WHERE subject = ? AND channel = 'access_token'`)
        .get(`oidc:${browserClient.clientId}`) as Parameters<typeof openDisclosure>[1];
      const { sub, login_email, display_name, teams, department } = claims(result.access_token);
      expect(await openDisclosure(fixture.env, row)).toEqual({ sub, login_email, display_name, teams, department });
      expect(await jwtVerify(result.id_token!, keys)).toMatchObject({ aud: browserClient.clientId, nonce: "client-nonce" });
      expect(claims(result.id_token!)).toMatchObject({ email: "admin@handoff.test", department: "finance", at_hash: expect.any(String) });
      expect(await json(await form(`${payments}/introspect`, { token: result.access_token }, service))).toMatchObject({ active: true, sub: fixture.adminId });
      expect(await json(await form(`${payments}/introspect`, { token: result.id_token! }, service))).toEqual({ active: false });

      const publicCode = await authorizeAndGetCode(publicClient);
      expect((await form(`${payments}/token`, { ...publicCode, client_id: publicClient.clientId, client_secret: "unexpected" })).status).toBe(401);
      await json<TokenResponse>(await form(`${payments}/token`, { ...publicCode, client_id: publicClient.clientId }));
      expect((await form(`${payments}/introspect`, { token: result.access_token, client_id: publicClient.clientId })).status).toBe(401);
    } finally {
      removeMember();
    }
  });

  test("authenticates M2M clients, isolates issuers, and retains the previous verification key after rotation", async () => {
    const fields = { grant_type: "client_credentials", scope: "payments:read" };
    expect((await form(`${payments}/token`, fields, { ...service, clientSecret: "wrong" })).status).toBe(401);
    expect((await form(`${partner}/token`, fields, service)).status).toBe(400);
    const first = await json<TokenResponse>(await form(`${payments}/token`, fields, service));
    expect(first).toMatchObject({ expires_in: 900, scope: "payments:read" });
    expect(first.id_token).toBeUndefined();
    expect(claims(first.access_token)).toMatchObject({ sub: service.clientId, client_id: service.clientId, aud: audience });
    expect(claims(first.access_token)).not.toHaveProperty("department");
    expect(await json(await form(`${partner}/introspect`, { token: first.access_token }, service))).toEqual({ active: false });

    const second = await json<TokenResponse>(await form(`${partner}/token`, {
      ...fields, client_id: servicePost.clientId, client_secret: servicePost.clientSecret!, audience: partnerAudience,
    }, undefined, { AEAD_SEALING_KEY: undefined }));
    const partnerKeys = await jwks(partner);
    expect(await jwtVerify(second.access_token, partnerKeys)).toMatchObject({ iss: `${ORIGIN}${partner}`, aud: partnerAudience });
    expect(await jwtVerify(first.access_token, partnerKeys)).toBeNull();
    expect(await json(await form(`${payments}/introspect`, { token: second.access_token }, service))).toEqual({ active: false });

    const [oldKey] = await jwks(payments);
    await json(await admin("/payments-api/rotate-key", "POST"));
    const rotated = await jwks(payments);
    expect(rotated).toHaveLength(2);
    expect(rotated[0].kid).not.toBe(oldKey.kid);
    expect(rotated[1]).toEqual(oldKey);
    expect(await json(await form(`${payments}/introspect`, { token: first.access_token }, service))).toMatchObject({ active: true });
    const next = await json<TokenResponse>(await form(`${payments}/token`, fields, service));
    expect(claims(next.access_token, 0).kid).toBe(rotated[0].kid);
    expect(await jwtVerify(next.access_token, rotated)).not.toBeNull();
  });

  test("deactivating a user invalidates introspection and blocks pending code redemption", async () => {
    const account = { name: "Payments User", email: "payments-user@handoff.test", password: PASSWORD, role: "user" };
    const created = await json<{ user: { id: string } }>(await fixture.call("/api/auth/admin/create-user", account, { cookie }));
    const userId = created.user.id;
    fixture.sqlite.query("INSERT INTO directory_group_members VALUES (?, ?, ?, ?)")
      .run(groupId, userId, fixture.adminId, new Date().toISOString());
    fixture.jar.clear();
    const signedIn = await fixture.call("/api/auth/sign-in/email", { email: account.email, password: account.password });
    expect(signedIn.status).toBe(200);
    const memberCookie = [...fixture.jar.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
    const first = await authorizeAndGetCode(publicClient, memberCookie);
    const pending = await authorizeAndGetCode(publicClient, memberCookie);
    const fields = { client_id: publicClient.clientId };
    const { access_token: accessToken } = await json<TokenResponse>(await form(`${payments}/token`, { ...first, ...fields }));
    expect(await json(await form(`${payments}/introspect`, { token: accessToken }, service))).toMatchObject({ active: true, sub: userId });
    fixture.sqlite.query('UPDATE "user" SET banned = 1 WHERE id = ?').run(userId);
    expect(await json(await form(`${payments}/introspect`, { token: accessToken }, service))).toEqual({ active: false });
    expect((await form(`${payments}/token`, { ...pending, ...fields })).status).toBe(400);
  });

  test("reserves the WorkPass v1 route, protects admin changes, and requires disable before delete", async () => {
    expect((await admin("", "POST", { ...serverInput, slug: "v1" })).status).toBe(400);
    expect((await request(`/oauth2/v1${discovery}`)).status).toBe(404);
    expect((await request("/oauth2/UPPER/jwks")).status).toBe(404);
    expect((await request("/oauth2/a/jwks")).status).toBe(404);
    const bff = await request("/oauth2/v1/authorize?client_id=example");
    expect(bff.status).toBe(302);
    const bffError = new URL(bff.headers.get("location")!, ORIGIN);
    expect(bffError.pathname).toBe("/api/auth/error");
    expect(bffError.searchParams.get("error")).toBe("invalid_request");
    expect((await request(adminPath)).status).toBe(401);
    expect((await request(`${adminPath}/payments-api/disable`, { method: "POST", headers: { cookie, origin: "https://other.test" } })).status).toBe(403);

    const path = "/temporary-issuer";
    await json(await admin("", "POST", { ...serverInput, slug: "temporary-issuer" }), 201);
    expect((await admin(path, "DELETE")).status).toBe(409);
    expect((await admin(path, "PUT", { slug: "moved-issuer" })).status).toBe(400);
    await json(await admin(path, "PUT", { name: "Updated issuer" }));
    const { policy: added } = await json<{ policy: { id: string } }>(await policy("temporary-issuer", [service.clientId], "client_credentials"), 201);
    expect((await admin(`/payments-api/policies/${added.id}`, "DELETE")).status).toBe(404);
    await json(await admin(`${path}/policies/${added.id}`, "DELETE"));
    await json(await admin(`${path}/disable`, "POST"));
    expect((await request(`/oauth2${path}/jwks`)).status).toBe(404);
    await json(await admin(`${path}/enable`, "POST"));
    expect((await request(`/oauth2${path}/jwks`)).status).toBe(200);
    await json(await admin(`${path}/disable`, "POST"));
    await json(await admin(path, "DELETE"));
    expect((await admin(path)).status).toBe(404);
    expect(fixture.sqlite.query("SELECT outcome FROM audit_events WHERE event_type = ? AND outcome = 'success'")
      .get("custom_authorization_server.delete")).toEqual({ outcome: "success" });
    await cleanupCustomAuthCodes(fixture.env, new Date(Date.now() + 61_000));
    expect(fixture.sqlite.query("SELECT COUNT(*) AS count FROM custom_auth_codes").get()).toEqual({ count: 0 });
  });
});
