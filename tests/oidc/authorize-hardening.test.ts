/**
 * The authorization endpoint is GET only, and withdrawn access also drops the
 * stored consent (and tokens), so a removed user is never handed a code
 * without asking.
 */

import { describe, expect, test } from "bun:test";
import { ORIGIN, startApp } from "./oidc-harness";
import { cleanupAccessRequests, revokeAccessRequest } from "../../src/access/requests";

const CHALLENGE = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq";

function authorizeParams(clientId: string, redirect: string) {
  return new URLSearchParams({
    client_id: clientId, redirect_uri: redirect, response_type: "code", scope: "openid profile email",
    state: "s", code_challenge: CHALLENGE, code_challenge_method: "S256",
  });
}

async function consentOnce(app: Awaited<ReturnType<typeof startApp>>, clientId: string, redirect: string) {
  const first = await app.call(`/api/auth/oauth2/authorize?${authorizeParams(clientId, redirect)}`);
  expect(first.status).toBe(302);
  const signed = new URL(first.headers.get("location")!, ORIGIN).search.slice(1);
  const consent = await app.call("/api/auth/oauth2/consent", { accept: true, oauth_query: signed });
  expect(consent.status).toBe(200);
  expect(app.sqlite.query('SELECT COUNT(*) AS n FROM "oauthConsent" WHERE clientId = ?').get(clientId)).toEqual({ n: 1 });
}

describe("authorization endpoint method", () => {
  test("a POST naming a blocked client next to a signed query for an allowed one gets no code", async () => {
    const app = await startApp();
    const { call, sqlite } = app;
    const wiki = (await app.makeApp("wiki", "https://wiki.example.com/callback")).clientId;
    const open = (await app.makeApp("open", "https://open.example.com/callback")).clientId;
    const group = (await (await call("/api/admin/directory-groups", { name: "sales", description: "" })).json() as { group: { id: string } }).group;
    const assignment = (slug: string, mode: string, groups?: string[]) =>
      call(`/api/admin/applications/${slug}/assignment`, { mode, groups }, {}, "PUT");
    expect((await assignment("wiki", "everyone")).status).toBe(200);
    expect((await assignment("open", "everyone")).status).toBe(200);
    const wikiParams = authorizeParams(wiki, "https://wiki.example.com/callback");

    await consentOnce(app, wiki, "https://wiki.example.com/callback");

    // Access to wiki is withdrawn: the stored consent goes with it.
    expect((await assignment("wiki", "groups", [group.id])).status).toBe(200);
    expect(sqlite.query('SELECT COUNT(*) AS n FROM "oauthConsent" WHERE clientId = ?').get(wiki)).toEqual({ n: 0 });
    expect((await call(`/api/auth/oauth2/authorize?${wikiParams}`)).status).toBe(403);

    // A signed query for the still-allowed app, obtained anonymously.
    const saved = new Map(app.jar);
    app.jar.clear();
    const anonymous = await call(`/api/auth/oauth2/authorize?${authorizeParams(open, "https://open.example.com/callback")}`);
    const signIn = await call(anonymous.headers.get("location")!);
    const oq = new URL(signIn.headers.get("location")!, ORIGIN).searchParams.get("oq")!;
    app.jar.clear();
    for (const [k, v] of saved) app.jar.set(k, v);
    expect(new URLSearchParams(oq).get("client_id")).toBe(open);

    // Put the consent row back to show the method alone stops the smuggle.
    sqlite.query(`INSERT INTO "oauthConsent" (id, clientId, userId, scopes, createdAt, updatedAt)
      VALUES ('again', ?, ?, '["openid","profile","email"]', ?, ?)`).run(wiki, app.adminId, Date.now(), Date.now());
    const body = new URLSearchParams(wikiParams);
    body.set("oauth_query", oq);
    for (const [type, payload] of [
      ["application/x-www-form-urlencoded", body.toString()],
      ["application/json", JSON.stringify(Object.fromEntries(body))],
    ] as const) {
      for (const path of ["/api/auth/oauth2/authorize", "/api/auth/oauth2/authorize/"]) {
        const smuggled = await call(path, payload, { "Content-Type": type });
        expect(smuggled.status).toBe(405);
        expect(smuggled.headers.get("allow")).toBe("GET");
        expect(smuggled.headers.get("location")).toBeNull();
        expect((await smuggled.json() as { error: string }).error).toBe("invalid_request");
      }
    }
    for (const method of ["PUT", "PATCH", "DELETE"]) {
      expect((await call(`/api/auth/oauth2/authorize?${wikiParams}`, "", {}, method)).status).toBe(405);
    }

    // The allowed app still completes through GET authorize and consent.
    await consentOnce(app, open, "https://open.example.com/callback");
  });
});

describe("withdrawn access drops consent and tokens", () => {
  async function seedTokens(app: Awaited<ReturnType<typeof startApp>>, clientId: string) {
    const now = Date.now();
    app.sqlite.query(`INSERT INTO "oauthAccessToken" (id, token, clientId, userId, scopes, createdAt, expiresAt)
      VALUES (?, ?, ?, ?, '["openid"]', ?, ?)`).run(crypto.randomUUID(), crypto.randomUUID(), clientId, app.adminId, now, now + 3_600_000);
  }
  const count = (app: Awaited<ReturnType<typeof startApp>>, table: string, clientId: string) =>
    (app.sqlite.query(`SELECT COUNT(*) AS n FROM "${table}" WHERE clientId = ?`).get(clientId) as { n: number }).n;

  test("removing the user from the group that grants the app", async () => {
    const app = await startApp();
    const wiki = (await app.makeApp("wiki", "https://wiki.example.com/callback")).clientId;
    const group = (await (await app.call("/api/admin/directory-groups", { name: "sales", description: "" })).json() as { group: { id: string } }).group;
    expect((await app.call(`/api/admin/directory-groups/${group.id}/members`, { userId: app.adminId })).status).toBe(201);
    expect((await app.call("/api/admin/applications/wiki/assignment", { mode: "groups", groups: [group.id] }, {}, "PUT")).status).toBe(200);
    await consentOnce(app, wiki, "https://wiki.example.com/callback");
    await seedTokens(app, wiki);
    expect((await app.call(`/api/admin/directory-groups/${group.id}/members/${app.adminId}`, undefined, { Origin: ORIGIN }, "DELETE")).status).toBe(200);
    expect(count(app, "oauthConsent", wiki)).toBe(0);
    expect(count(app, "oauthAccessToken", wiki)).toBe(0);
  });

  test("a narrowing access-policy change", async () => {
    const app = await startApp();
    const wiki = (await app.makeApp("wiki", "https://wiki.example.com/callback")).clientId;
    const group = (await (await app.call("/api/admin/directory-groups", { name: "sales", description: "" })).json() as { group: { id: string } }).group;
    await consentOnce(app, wiki, "https://wiki.example.com/callback");
    const put = await app.call("/api/admin/app-access-policies", { subject: `oidc:${wiki}`, groups: [group.id] }, {}, "PUT");
    expect(put.status).toBe(200);
    expect(count(app, "oauthConsent", wiki)).toBe(0);
  });

  async function seedGrant(app: Awaited<ReturnType<typeof startApp>>, clientId: string, expiresAt: string) {
    const now = new Date().toISOString();
    app.sqlite.exec(`INSERT INTO request_rules (id, name, created_by, created_at) VALUES ('rule', 'rule', 'a', '${now}')`);
    app.sqlite.query(`INSERT INTO request_rule_bindings (id, subject, rule_id, pending_expiry_seconds, max_granted_expiry_seconds, created_by, created_at)
      VALUES ('binding', ?, 'rule', 3600, 86400, 'a', ?)`).run(`oidc:${clientId}`, now);
    app.sqlite.query(`INSERT INTO access_requests (id, subject, user_id, binding_id, justification, status, requested_expiry_seconds, granted_expires_at, pending_expires_at, created_at)
      VALUES ('req', ?, ?, 'binding', 'why', 'approved', 3600, ?, ?, ?)`).run(`oidc:${clientId}`, app.adminId, expiresAt, now, now);
    app.sqlite.query(`INSERT INTO app_temporal_grants (request_id, subject, user_id, granted_at, expires_at, approved_by)
      VALUES ('req', ?, ?, ?, ?, 'reviewer')`).run(`oidc:${clientId}`, app.adminId, now, expiresAt);
  }

  async function grantOnlyApp() {
    const app = await startApp();
    const wiki = (await app.makeApp("wiki", "https://wiki.example.com/callback")).clientId;
    const group = (await (await app.call("/api/admin/directory-groups", { name: "sales", description: "" })).json() as { group: { id: string } }).group;
    expect((await app.call("/api/admin/applications/wiki/assignment", { mode: "groups", groups: [group.id] }, {}, "PUT")).status).toBe(200);
    return { app, wiki, group };
  }

  test("revoking a just-in-time grant", async () => {
    const { app, wiki } = await grantOnlyApp();
    await seedGrant(app, wiki, new Date(Date.now() + 3_600_000).toISOString());
    await consentOnce(app, wiki, "https://wiki.example.com/callback");
    await seedTokens(app, wiki);
    expect(await revokeAccessRequest(app.env, "req", "admin")).toBe(true);
    expect(count(app, "oauthConsent", wiki)).toBe(0);
    expect(count(app, "oauthAccessToken", wiki)).toBe(0);
    // A second revocation is a no-op and touches nothing.
    await seedTokens(app, wiki);
    expect(await revokeAccessRequest(app.env, "req", "admin")).toBe(false);
    expect(count(app, "oauthAccessToken", wiki)).toBe(1);
  });

  test("a just-in-time grant running out", async () => {
    const { app, wiki } = await grantOnlyApp();
    await seedGrant(app, wiki, new Date(Date.now() + 3_600_000).toISOString());
    await consentOnce(app, wiki, "https://wiki.example.com/callback");
    await seedTokens(app, wiki);
    // Still active: cleanup leaves it alone.
    await cleanupAccessRequests(app.env, Date.now());
    expect(count(app, "oauthConsent", wiki)).toBe(1);
    app.sqlite.query("UPDATE app_temporal_grants SET expires_at = ?").run(new Date(Date.now() - 1000).toISOString());
    await cleanupAccessRequests(app.env, Date.now());
    expect(count(app, "oauthConsent", wiki)).toBe(0);
    expect(count(app, "oauthAccessToken", wiki)).toBe(0);
    expect(app.sqlite.query("SELECT access_withdrawn_at IS NOT NULL AS done FROM app_temporal_grants").get()).toEqual({ done: 1 });
  });

  test("an expired grant keeps what a group still grants", async () => {
    const { app, wiki, group } = await grantOnlyApp();
    await seedGrant(app, wiki, new Date(Date.now() + 3_600_000).toISOString());
    await consentOnce(app, wiki, "https://wiki.example.com/callback");
    expect((await app.call(`/api/admin/directory-groups/${group.id}/members`, { userId: app.adminId })).status).toBe(201);
    app.sqlite.query("UPDATE app_temporal_grants SET expires_at = ?").run(new Date(Date.now() - 1000).toISOString());
    await cleanupAccessRequests(app.env, Date.now());
    expect(count(app, "oauthConsent", wiki)).toBe(1);
    expect(app.sqlite.query("SELECT access_withdrawn_at IS NOT NULL AS done FROM app_temporal_grants").get()).toEqual({ done: 1 });
  });
});
