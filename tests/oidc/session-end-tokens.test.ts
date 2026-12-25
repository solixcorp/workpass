import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { generatePKCEPair } from "./oidc-crypto";

/**
 * Deleting a session row sets "sessionId" of its OAuth tokens to NULL (ON DELETE SET NULL), and the
 * provider checks the session of an opaque access token only when it has an id. The provider's own
 * sign-out revokes the session's access tokens first; a direct `DELETE FROM "session"` does not, so
 * such a token stays active until it expires. That is the documented limit "Ending one session does
 * not revoke OAuth tokens already issued" (docs/operations/production-checklist.md, pinned by
 * tests/auth/universal-logout.test.ts), kept until the product decides otherwise: see the todo below.
 */
async function setup() {
  const { db, sqlite } = createTestD1();
  const base = "http://127.0.0.1:8787";
  const env = { DB: db, AUTH_BASE_URL: base, AUTH_SECRET: "integration-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-012345",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-012345",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    ENABLE_DYNAMIC_CLIENT_REGISTRATION: "true", CLIENT_REGISTRATION_TOKEN: "register-token-0123456789abcdef-012345" } as unknown as Env;
  const jar = () => new Map<string, string>();
  const call = async (cookies: Map<string, string> | null, path: string, options: { method?: string; body?: unknown; headers?: Record<string, string>; form?: string } = {}) => {
    const headers: Record<string, string> = { Origin: base, ...options.headers };
    if (cookies?.size) headers.Cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (options.form !== undefined) headers["Content-Type"] = "application/x-www-form-urlencoded";
    const res = await worker.fetch(new Request(base + path, { method: options.method ?? "GET", headers,
      body: options.form ?? (options.body === undefined ? undefined : JSON.stringify(options.body)) }), env, {} as ExecutionContext);
    for (const cookie of cookies ? res.headers.getSetCookie() : []) {
      const pair = cookie.split(";")[0]!; const at = pair.indexOf("=");
      if (at > 0) cookies!.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return res;
  };
  expect((await call(null, "/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await call(null, "/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
    body: { username: "tokenadmin", email: "admin@tokens.test", name: "Admin", password: "TokensOnly-7d9Kpw9zL2" } })).status).toBe(201);
  const signIn = async () => {
    const cookies = jar();
    expect((await call(cookies, "/api/auth/sign-in/username", { method: "POST", body: { username: "tokenadmin", password: "TokensOnly-7d9Kpw9zL2" } })).status).toBe(200);
    return cookies;
  };
  const register = async (body: Record<string, unknown>) => {
    const response = await call(null, "/api/auth/oauth2/register", { method: "POST", headers: { Authorization: `Bearer ${env.CLIENT_REGISTRATION_TOKEN}` }, body });
    expect(response.status).toBe(201);
    const client = await response.json() as { client_id: string; client_secret: string };
    await db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, 'oidc', ?, 1, 'test', '2026-01-01', '2026-01-01')")
      .bind(`app-${client.client_id}`, `app-${client.client_id}`, String(body.client_name), client.client_id).run();
    return client;
  };
  const web = await register({ client_name: "web-rp", redirect_uris: ["https://rp.example.test/callback"], token_endpoint_auth_method: "client_secret_basic",
    grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], scope: "openid profile email offline_access" });
  const basic = (client: { client_id: string; client_secret: string }) => `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`;
  const tokens = async (cookies: Map<string, string>, scope: string) => {
    const pkce = await generatePKCEPair();
    const authorize = await call(cookies, `/api/auth/oauth2/authorize?${new URLSearchParams({ client_id: web.client_id,
      redirect_uri: "https://rp.example.test/callback", response_type: "code", scope, prompt: "consent",
      code_challenge: pkce.challenge, code_challenge_method: "S256" })}`);
    expect(authorize.status).toBe(302);
    const oauthQuery = new URL(authorize.headers.get("location")!, base).search.slice(1);
    const consent = await call(cookies, "/api/auth/oauth2/consent", { method: "POST", body: { oauth_query: oauthQuery, accept: true, scopes: scope.split(" ") } });
    expect(consent.status).toBe(200);
    const code = new URL((await consent.json() as { url: string }).url).searchParams.get("code")!;
    const token = await call(null, "/api/auth/oauth2/token", { method: "POST", headers: { Authorization: basic(web) }, form: new URLSearchParams({ grant_type: "authorization_code", code,
      redirect_uri: "https://rp.example.test/callback", code_verifier: pkce.verifier }).toString() });
    expect(token.status).toBe(200);
    return await token.json() as { access_token: string; refresh_token?: string };
  };
  const introspect = async (token: string, client = web) => {
    const response = await call(null, "/api/auth/oauth2/introspect", { method: "POST", headers: { Authorization: basic(client) },
      form: new URLSearchParams({ token, token_type_hint: "access_token" }).toString() });
    expect(response.status).toBe(200);
    return (await response.json() as { active: boolean }).active;
  };
  const userinfo = async (token: string) => (await call(null, "/api/auth/oauth2/userinfo", { headers: { Authorization: `Bearer ${token}` } })).status;
  const refresh = async (token: string) => {
    const response = await call(null, "/api/auth/oauth2/token", { method: "POST", headers: { Authorization: basic(web) },
      form: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token }).toString() });
    return { status: response.status, body: await response.json() as { access_token?: string; refresh_token?: string } };
  };
  return { sqlite, call, signIn, register, basic, tokens, introspect, userinfo, refresh };
}

test("after a sign-out, an access token of that session is no longer active", async () => {
  const { call, signIn, tokens, introspect, userinfo, sqlite } = await setup();
  const cookies = await signIn();
  const { access_token: token } = await tokens(cookies, "openid profile email");
  expect(token.split(".").length).toBe(1);
  expect(await introspect(token)).toBe(true);
  expect(await userinfo(token)).toBe(200);
  expect((await call(cookies, "/api/auth/sign-out", { method: "POST", body: {} })).status).toBe(200);
  expect(await introspect(token)).toBe(false);
  expect(await userinfo(token)).toBe(401);
  sqlite.close();
});

// Fails today (introspection true, userinfo 200): run with `bun test --todo`.
test.todo("a session ended by a direct delete (another device's sign-out, an administrator, a moved network) takes its access tokens along", async () => {
  const { call, signIn, tokens, introspect, userinfo, sqlite } = await setup();
  const phone = await signIn();
  const laptop = await signIn();
  const { access_token: token } = await tokens(phone, "openid profile email");
  const phoneSession = sqlite.query('SELECT "sessionId" AS id FROM "oauthAccessToken" LIMIT 1').get() as { id: string };
  expect(phoneSession.id).toBeTruthy();
  // DELETE /api/security/sessions/:id runs `DELETE FROM "session"` itself, like most ways a session ends here.
  expect((await call(laptop, `/api/security/sessions/${phoneSession.id}`, { method: "DELETE" })).status).toBe(200);
  expect({ introspection: await introspect(token), userinfo: await userinfo(token) }).toEqual({ introspection: false, userinfo: 401 });
  expect(sqlite.query('SELECT "sessionId" AS id, revoked FROM "oauthAccessToken"').get()).toMatchObject({ id: null, revoked: expect.any(Number) });
  sqlite.close();
});

test("offline access survives the sign-out, as it is meant to", async () => {
  const { call, signIn, tokens, introspect, refresh, sqlite } = await setup();
  const cookies = await signIn();
  const issued = await tokens(cookies, "openid offline_access");
  expect(issued.refresh_token).toBeTruthy();
  expect((await call(cookies, "/api/auth/sign-out", { method: "POST", body: {} })).status).toBe(200);
  expect(await introspect(issued.access_token)).toBe(false);
  const renewed = await refresh(issued.refresh_token!);
  expect(renewed.status).toBe(200);
  expect(await introspect(renewed.body.access_token!)).toBe(true);
  sqlite.close();
});

test("a token that never had a session (client credentials) and earlier rows are left as they are", async () => {
  const { call, signIn, basic, introspect, sqlite } = await setup();
  const admin = await signIn();
  const created = await call(admin, "/api/admin/oidc-clients", { method: "POST", body: { name: "service", applicationType: "service", scopes: ["reports.read"] } });
  expect(created.status).toBe(201);
  const { client, clientSecret } = await created.json() as { client: { clientId: string }; clientSecret: string };
  const service = { client_id: client.clientId, client_secret: clientSecret };
  sqlite.query('UPDATE "oauthClient" SET disabled = 0 WHERE clientId = ?').run(client.clientId);
  expect((await call(admin, "/api/admin/applications", { method: "POST", body: { slug: "service", name: "service", protocol: "oidc", binding: client.clientId } })).status).toBe(201);
  sqlite.query("UPDATE applications SET enabled = 1 WHERE protocol = 'oidc' AND binding = ?").run(client.clientId);
  const response = await call(null, "/api/auth/oauth2/token", { method: "POST", headers: { Authorization: basic(service) }, form: "grant_type=client_credentials&scope=reports.read" });
  expect(response.status).toBe(200);
  const { access_token: token } = await response.json() as { access_token: string };
  // An access token whose session went away before the revocation existed keeps working until it expires.
  const now = Date.now();
  sqlite.query(`INSERT INTO "oauthAccessToken" (id, token, clientId, sessionId, userId, expiresAt, createdAt, scopes)
    SELECT 'earlier', 'earlier-digest', clientId, NULL, userId, ?, ?, scopes FROM "oauthAccessToken" LIMIT 1`).run(now + 3_600_000, now);
  sqlite.query('DELETE FROM "session"').run();
  expect(await introspect(token, service)).toBe(true);
  expect(sqlite.query('SELECT revoked FROM "oauthAccessToken"').all()).toEqual([{ revoked: null }, { revoked: null }]);
  sqlite.close();
});
