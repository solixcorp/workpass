import { expect, test } from "bun:test";
import worker from "../src/index";
import { recordDisclosure, openDisclosure, APP_RECORD_RETENTION_MS, type DisclosureChannel } from "../src/applications/disclosures";
import { cleanupAppActivity } from "../src/applications/activity-store";
import { upsertClaimReleasePolicy } from "../src/claims/release-policy";
import { setObjectAttributes } from "../src/objects/attributes";
import { generatePKCEPair } from "./oidc/oidc-crypto";
import { ORIGIN, PASSWORD, startApp } from "./oidc/oidc-harness";
import type { Env } from "../src/env";
import { auditRequestContext } from "../src/audit/request-context";
import { createScimOperation } from "../src/scim/operations";
import { executeScimOperation } from "../src/scim/executor";
import { CUSTOM_ATTRIBUTES_URN } from "../src/scim/client";

const callback = "https://app-usage.test/callback";

function cookieOf(jar: Map<string, string>): string {
  return [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
}

async function callWithWork(env: Env, path: string, headers: HeadersInit, body?: Record<string, unknown> | URLSearchParams) {
  const pending: Promise<unknown>[] = [];
  const requestHeaders = new Headers(headers);
  if (body && !(body instanceof URLSearchParams)) requestHeaders.set("Content-Type", "application/json");
  if (body) requestHeaders.set("Origin", ORIGIN);
  const response = await worker.fetch(new Request(`${ORIGIN}${path}`, { headers: requestHeaders,
    method: body ? "POST" : "GET", body: body instanceof URLSearchParams ? body : body ? JSON.stringify(body) : null, redirect: "manual" }), env,
  { waitUntil: (work: Promise<unknown>) => pending.push(work), passThroughOnException: () => {} } as unknown as ExecutionContext);
  for (const work of pending) await work;
  return response;
}

test("OIDC journals the actual ID token and UserInfo, and scopes the admin views", async () => {
  const app = await startApp({ ENABLE_ATTRIBUTE_CLAIMS: "true" });
  const adminCookie = cookieOf(app.jar);
  const current = await app.makeApp("disclosure", callback, { tokenEndpointAuthMethod: "client_secret_post" });
  await app.makeApp("other-app", "https://other-app.test/callback");
  const clientId = current.clientId;
  await setObjectAttributes(app.env, "user", app.adminId, { employee_number: "private-number" }, app.adminId);
  await upsertClaimReleasePolicy(app.env, { subject: `oidc:${clientId}`, allowAccountClaims: false, allowUserAttributes: false }, app.adminId);
  const main = "/api/admin/applications/disclosure";
  const pkce = await generatePKCEPair();
  const authorize = await callWithWork(app.env, `/api/auth/oauth2/authorize?${new URLSearchParams({ client_id: clientId,
    redirect_uri: callback, response_type: "code", scope: "openid profile email", code_challenge: pkce.challenge, code_challenge_method: "S256" })}`, { Cookie: adminCookie });
  expect(authorize.status).toBe(302);
  const consent = await callWithWork(app.env, "/api/auth/oauth2/consent", { Cookie: adminCookie }, {
    oauth_query: new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1), accept: true, scopes: ["openid", "profile", "email"],
  });
  expect(consent.status).toBe(200);
  const { url } = await consent.json() as { url: string };
  const code = new URL(url).searchParams.get("code")!;
  const response = await callWithWork(app.env, "/api/auth/oauth2/token", {}, new URLSearchParams({
    grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: pkce.verifier,
    client_id: clientId, client_secret: current.clientSecret!,
  }));
  expect(response.status).toBe(200);
  const issued = await response.json() as { access_token: string; id_token: string };
  const raw = Buffer.from(issued.id_token.split(".")[1]!, "base64url").toString();
  const sent = JSON.parse(raw) as Record<string, unknown>;
  const auth = { Authorization: `Bearer ${issued.access_token}` };
  const userInfoResponse = await callWithWork(app.env, "/api/auth/oauth2/userinfo", auth);
  expect(userInfoResponse.status).toBe(200);
  const userInfo = await userInfoResponse.json();
  expect((await callWithWork(app.env, "/api/auth/oauth2/userinfo", auth)).status).toBe(200);
  const introspection = await callWithWork(app.env, "/api/auth/oauth2/introspect", {}, new URLSearchParams({
    token: issued.access_token, client_id: clientId, client_secret: current.clientSecret!,
  }));
  expect(introspection.status).toBe(200);
  const checked = await introspection.json() as Record<string, unknown>;
  expect(checked.active).toBeTrue();
  const person = `person=${app.adminId}`;
  const full = await app.call(`${main}/disclosures?${person}&values=1`);
  expect(full.status).toBe(200);
  const disclosures = (await full.json() as { records: Array<{ channel: string; fields: Array<{ name: string; value: unknown }>; count: number }> }).records;
  const idToken = disclosures.find((row) => row.channel === "id_token")!;
  expect(Object.fromEntries(idToken.fields.map(({ name, value }) => [name, value]))).toEqual({
    email: sent.email, email_verified: sent.email_verified, name: sent.name, sub: sent.sub,
  });
  const lookup = disclosures.find((row) => row.channel === "userinfo")!;
  expect(Object.fromEntries(lookup.fields.map(({ name, value }) => [name, value]))).toEqual(userInfo);
  expect(lookup.count).toBe(1);
  const checkedFields = disclosures.find((row) => row.channel === "introspection")!;
  expect(Object.fromEntries(checkedFields.fields.map(({ name, value }) => [name, value]))).toMatchObject({ sub: checked.sub });
  expect(JSON.stringify(disclosures)).not.toContain("private-number");
  expect(app.sqlite.query("SELECT COUNT(*) AS count FROM audit_events WHERE event_type = 'app.disclosures.values_read'").get()).toEqual({ count: 1 });
  expect(await (await app.call("/api/admin/applications/other-app/disclosures")).json()).toEqual({ fields: [] });
  const usage = await app.call(`${main}/usage?q=admin`);
  expect(usage.status).toBe(200);
  expect(await usage.json()).toMatchObject({ totals: { people7: 1, people30: 1, signIns30: 1 },
    people: [expect.objectContaining({ id: app.adminId, count: 1, access: { token: 1, consent: 1 } })] });
  const countQueries = async () => {
    let statements = 0;
    const original = app.env.DB;
    const db = { ...original, prepare(sql: string) {
      if (/\b(?:app_activity_events|app_temporal_grants)\b/.test(sql)) statements++;
      const statement = original.prepare(sql);
      const bind = statement.bind.bind(statement);
      statement.bind = (...parameters: unknown[]) => {
        expect(parameters.length).toBeLessThanOrEqual(100);
        return bind(...parameters);
      };
      return statement;
    } } as D1Database;
    const result = await callWithWork({ ...app.env, DB: db }, `${main}/usage`, { Cookie: adminCookie });
    expect(result.status).toBe(200);
    return { statements, result: await result.json() as { people: unknown[]; total: number } };
  };
  const one = await countQueries();
  const time = new Date().toISOString();
  for (let index = 0; index < 25; index++) {
    const id = `viewer-${index}`;
    app.sqlite.query('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 0, ?, ?)')
      .run(id, id, `${id}@app-usage.test`, time, time);
    app.sqlite.query("INSERT INTO app_activity_events (id, subject, user_id, kind, method, occurred_at) VALUES (?, ?, ?, 'issuance', 'oidc', ?)")
      .run(id, `oidc:${clientId}`, id, time);
  }
  const many = await countQueries();
  expect(one.result.people).toHaveLength(1);
  expect(many.result.people).toHaveLength(20);
  expect(many.result.total).toBe(26);
  expect(many.statements).toBe(one.statements);

  for (const role of ["auditor", "app_admin", "helpdesk"]) {
    const email = `${role}@app-usage.test`;
    const created = await app.call("/api/auth/admin/create-user", { name: role, email, password: PASSWORD }, { Cookie: adminCookie });
    expect(created.status).toBe(200);
    const user = (await created.json() as { user: { id: string } }).user;
    expect((await app.call(`/api/admin/admin-roles/${user.id}`, { roles: [role] }, { Cookie: adminCookie }, "PUT")).status).toBe(200);
    app.jar.clear();
    expect((await app.call("/api/auth/sign-in/email", { email, password: PASSWORD })).status).toBe(200);
    const visible = await app.call(`${main}/usage`);
    if (role === "helpdesk") { expect(visible.status).toBe(403); continue; }
    expect(visible.status).toBe(200);
    const text = await visible.text();
    if (role === "app_admin") {
      expect(JSON.parse(text)).toMatchObject({ people: [], events: [], totals: { lastAt: null, people30: 26 } });
      expect(text).not.toContain(app.adminId);
      expect(text).not.toContain("admin@handoff.test");
      expect(text).not.toContain("127.0.0.1");
      expect((await app.call(`${main}/disclosures?${person}`)).status).toBe(403);
      expect((await app.call(`${main}/log`)).status).toBe(403);
    } else {
      const log = await app.call(`${main}/log?size=50`);
      expect(await log.text()).toContain("admin@handoff.test");
      expect(await (await app.call(`${main}/disclosures?${person}`)).text()).not.toContain("admin@handoff.test");
    }
    expect((await app.call(`${main}/disclosures?${person}&values=1`)).status).toBe(403);
  }
  const retryPkce = await generatePKCEPair();
  const again = await callWithWork(app.env, `/api/auth/oauth2/authorize?${new URLSearchParams({ client_id: clientId,
    redirect_uri: callback, response_type: "code", scope: "openid profile email", code_challenge: retryPkce.challenge, code_challenge_method: "S256" })}`, { Cookie: adminCookie });
  const retryCode = new URL(again.headers.get("location")!, ORIGIN).searchParams.get("code")!;
  expect(retryCode).toBeTruthy();
  app.sqlite.exec("DROP TABLE app_disclosures");
  expect((await callWithWork(app.env, "/api/auth/oauth2/token", {}, new URLSearchParams({ grant_type: "authorization_code",
    code: retryCode, redirect_uri: callback, code_verifier: retryPkce.verifier, client_id: clientId, client_secret: current.clientSecret! }))).status).toBe(200);
});

test("disclosures are sealed, deduplicated, retained and removed with their app or person", async () => {
  const { env, sqlite, adminId, makeApp } = await startApp();
  const { clientId } = await makeApp("store", callback);
  const source = { subject: `oidc:${clientId}`, userId: adminId, channel: "id_token" } as const;
  const now = Date.now() - 10_800_000;
  const fields = { email: "sealed@example.test", sub: "app-identifier", iss: "issuer", at_hash: "hash",
    password: "not-stored", client_secret: "not-stored", nonce: "not-stored", authorization_code: "not-stored",
    nested: { display: "Test user", signature: "not-stored", token: "not-stored" } };
  await Promise.all([recordDisclosure(env, source, fields, now), recordDisclosure(env, source, fields, now + 250)]);
  await recordDisclosure(env, source, fields, now + 3_600_250);
  const rows = () => sqlite.query("SELECT subject, user_id AS userId, channel, digest, fields, sealed_values AS sealedValues, count FROM app_disclosures ORDER BY first_at").all() as Array<{
    subject: string; userId: string; channel: DisclosureChannel; digest: string; fields: string; sealedValues: string; count: number;
  }>;
  expect(rows()).toHaveLength(1);
  const row = rows()[0]!;
  expect(row.count).toBe(2);
  expect(row.fields).toBe('["email","nested","sub"]');
  expect(row.sealedValues).toMatch(/^v[12]\./);
  expect(JSON.stringify(row)).not.toContain("sealed@example.test");
  expect(await openDisclosure(env, row)).toEqual({ email: fields.email, sub: fields.sub, nested: { display: "Test user" } });
  await expect(openDisclosure(env, { ...row, subject: "oidc:other" })).rejects.toThrow();
  await recordDisclosure(env, source, { ...fields, email: "changed@example.test" }, now + 3_600_500);
  expect(rows()).toHaveLength(2);
  await cleanupAppActivity(env, now + APP_RECORD_RETENTION_MS + 3_600_251);
  expect(rows()).toHaveLength(1);

  sqlite.query('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 0, ?, ?)')
    .run("temporary-person", "Temporary", "temporary@app-usage.test", now, now);
  await recordDisclosure(env, { ...source, userId: "temporary-person", channel: "scim" }, { displayName: "Temporary" });
  expect(rows()).toHaveLength(2);
  sqlite.query('DELETE FROM "user" WHERE id = ?').run("temporary-person");
  expect(rows()).toHaveLength(1);
  sqlite.query('DELETE FROM applications WHERE slug = ?').run("store");
  expect(rows()).toEqual([]);
});

test("outbound SCIM journals the profile fields in the HTTP request without its bearer credential", async () => {
  const { env, sqlite, adminId, makeApp } = await startApp({ ENABLE_SCIM_ATTRIBUTE_RELEASE: "true" });
  await makeApp("scim-journal", callback);
  const appId = (sqlite.query("SELECT id FROM applications WHERE slug = ?").get("scim-journal") as { id: string }).id;
  await setObjectAttributes(env, "user", adminId, { employee_number: "4711" }, adminId);
  const targetId = "app:scim-journal";
  const operation = await createScimOperation(env, { targetId, userId: adminId, operation: "create" });
  const pending: Promise<unknown>[] = [];
  const original = globalThis.fetch;
  let sent: Record<string, unknown> | undefined;
  globalThis.fetch = (async (_url, request) => {
    sent = JSON.parse(String(request?.body));
    return Response.json({ id: "scim-person-1" }, { status: 201 });
  }) as typeof fetch;
  try {
    const delivered = await auditRequestContext.run({ ip: null, geo: null, waitUntil: (work) => { pending.push(work); } },
      () => executeScimOperation(env, { targetId, applicationId: appId,
        target: { baseUrl: "https://scim.example.test", bearerToken: "scim-fixture-secret" } }, operation!));
    expect(delivered).toBeTrue();
    for (const work of pending) await work;
  } finally { globalThis.fetch = original; }
  const row = sqlite.query(`SELECT subject, user_id AS userId, channel, digest, sealed_values AS sealedValues
    FROM app_disclosures WHERE channel = 'scim'`).get() as Parameters<typeof openDisclosure>[1];
  expect(await openDisclosure(env, row)).toEqual({ active: sent?.active, displayName: sent?.displayName,
    emails: sent?.emails, externalId: sent?.externalId, userName: sent?.userName,
    [`${CUSTOM_ATTRIBUTES_URN}:employee_number`]: (sent?.[CUSTOM_ATTRIBUTES_URN] as Record<string, unknown>).employee_number });
});

test("a portal bookmark counts openings and has no sign-in disclosures", async () => {
  const app = await startApp();
  expect((await app.call("/api/admin/applications", { slug: "saved-link", name: "Saved link", protocol: "bookmark", launchUrl: callback })).status).toBe(201);
  expect((await app.call("/api/admin/applications/saved-link/enable", {})).status).toBe(200);
  const { applications } = await (await app.call("/api/applications")).json() as { applications: Array<{ slug: string; launchUrl: string }> };
  const launch = applications.find((entry) => entry.slug === "saved-link")?.launchUrl;
  expect(launch).toBe("/api/applications/saved-link/open");
  const cookie = cookieOf(app.jar);
  const opened = await callWithWork(app.env, launch!, { Cookie: cookie, "Sec-Fetch-Site": "same-origin" });
  expect(opened.status).toBe(302);
  expect(opened.headers.get("Location")).toBe(callback);
  await callWithWork(app.env, launch!, { Cookie: cookie, "Sec-Fetch-Site": "cross-site" });
  expect(await (await app.call("/api/admin/applications/saved-link/usage")).json()).toMatchObject({
    totals: { openings30: 1, signIns30: 0, people30: 1 }, total: 1, events: [],
  });
  const log = async (query = "") => await (await app.call(`/api/admin/applications/saved-link/log${query}`)).json() as { events: unknown[]; total: number; size: number };
  expect(await log()).toMatchObject({ total: 1, page: 1, size: 20, events: [{ kind: "opening", method: "bookmark", reason: null, email: "admin@handoff.test" }] });
  expect(await log("?kind=opening&q=HANDOFF&size=50")).toMatchObject({ total: 1, size: 50 });
  for (const query of ["?kind=refused", "?q=nobody", "?page=2"]) expect((await log(query)).events).toEqual([]);
  expect(await (await app.call("/api/admin/applications/saved-link/disclosures")).json()).toEqual({ fields: [] });
});
