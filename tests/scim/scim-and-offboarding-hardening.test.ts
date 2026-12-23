import { describe, expect, test } from "bun:test";
import { createScimUser, validScimTargetUrl } from "../../src/scim/client";
import { deliverPush } from "../../src/ssf/push";
import { createSsfInbox, ensureSsfInboxTable } from "../../src/ssf/inbox";
import { createTestD1 } from "../test-d1";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { dispatchPendingEventNotifications } from "../../src/policies/notifications";

describe("outbound destination hardening", () => {
  test("rejects private targets and keeps the explicit development exception", async () => {
    expect(validScimTargetUrl("https://169.254.169.254/scim/v2")).toBe(false);
    expect(validScimTargetUrl("https://127.0.0.1/scim/v2", true)).toBe(false);
    expect(validScimTargetUrl("http://127.0.0.1/scim/v2", true)).toBe(true);
    expect(validScimTargetUrl("http://127.0.0.1/scim/v2")).toBe(false);
    expect(await createScimUser({ baseUrl: "https://127.0.0.1", bearerToken: "secret" }, { externalId: "1", userName: "u", active: true })).toEqual({ ok: false, kind: "invalid_configuration" });
    await expect(deliverPush("https://169.254.169.254/", "set", undefined)).rejects.toThrow();
  });
});

describe("SSF inbox processing", () => {
  test("revokes sessions once and records a processed event", async () => {
    const { db, sqlite } = createTestD1();
    sqlite.exec('CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT); CREATE TABLE "session" (id TEXT PRIMARY KEY, "userId" TEXT); INSERT INTO "user" VALUES (\'u1\', \'u@example.test\'); INSERT INTO "session" VALUES (\'s1\', \'u1\')');
    await ensureSsfInboxTable(db);
    const inbox = createSsfInbox(db);
    const claims = { iss: "https://issuer.test", jti: "event-1", aud: "aud", iat: 1, sub_id: { format: "email", email: "U@example.test" }, events: { "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {} } };
    expect(await inbox.persist("stream", claims, "token")).toBe("inserted");
    expect(sqlite.query('SELECT COUNT(*) AS n FROM "session"').get()).toEqual({ n: 0 });
    expect(sqlite.query("SELECT state FROM ssf_inbox").get()).toEqual({ state: "processed" });
    sqlite.exec('INSERT INTO "session" VALUES (\'s2\', \'u1\')');
    expect(await inbox.persist("stream", claims, "token")).toBe("duplicate");
    expect(sqlite.query('SELECT COUNT(*) AS n FROM "session"').get()).toEqual({ n: 1 });
  });
});

test("inbound SCIM authenticates, filters and counts across pages", async () => {
  const { db, sqlite } = createTestD1();
  const token = "scim-test-token-0123456789-0123456789";
  const env = { DB: db, AUTH_SECRET: "test-secret-012345678901234567890123456", AUTH_BASE_URL: "https://auth.example.test", ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: token, ENABLE_INBOUND_SCIM: "true", INBOUND_SCIM_BEARER_TOKEN: token } as unknown as Env;
  const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  const call = (path: string, authorized = true) => mod.fetch(new Request(`https://auth.example.test${path}`, { headers: authorized ? { Authorization: `Bearer ${token}` } : {} }), env, execution);
  const migration = await mod.fetch(new Request("https://auth.example.test/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${token}` } }), env, execution);
  expect(migration.status).toBe(200);
  sqlite.exec(`INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt, role, banned) VALUES ('u1', 'One', 'one@example.test', 0, '2025-01-01', '2025-01-01', 'user', 0), ('u2', 'Two', 'two@example.test', 0, '2025-01-02', '2025-01-02', 'user', 1)`);
  const denied = await call("/scim/v2/Users", false);
  expect(denied.status).toBe(401);
  expect(denied.headers.get("www-authenticate")).toBe('Bearer realm="scim"');
  expect(denied.headers.get("content-type")).toBe("application/scim+json; charset=utf-8");
  const invalid = await call(`/scim/v2/Users?filter=${encodeURIComponent('name co "x"')}`);
  expect(invalid.status).toBe(400);
  expect((await invalid.json() as { scimType: string }).scimType).toBe("invalidFilter");
  const page = await (await call("/scim/v2/Users?count=1")).json() as { totalResults: number; Resources: unknown[] };
  expect(page.totalResults).toBe(2);
  expect(page.Resources).toHaveLength(1);
  const emails = await (await call(`/scim/v2/Users?filter=${encodeURIComponent('emails.value EQ "one@example.test"')}`)).json() as { totalResults: number };
  expect(emails.totalResults).toBe(1);
  const inactive = await (await call(`/scim/v2/Users?filter=${encodeURIComponent("active eq FALSE")}`)).json() as { totalResults: number };
  expect(inactive.totalResults).toBe(1);
  sqlite.exec(`INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt, role, banned) VALUES ('admin', 'Admin', 'admin@example.test', 0, '2025-01-03', '2025-01-03', 'admin', 0)`);
  const write = (path: string, method: string, body?: unknown) => mod.fetch(new Request(`https://auth.example.test${path}`, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) }), env, execution);
  expect((await write("/scim/v2/Users/admin", "PUT", { userName: "admin@example.test", name: { formatted: "Admin" } })).status).toBe(403);
  expect((await write("/scim/v2/Users/admin", "PATCH", { Operations: [{ op: "replace", path: "name.formatted", value: "Changed" }] })).status).toBe(403);
  expect((await write("/scim/v2/Users/admin", "DELETE")).status).toBe(403);
  const created = await write("/scim/v2/Groups", "POST", { displayName: "Engineering", members: [{ value: "u1" }] });
  expect(created.status).toBe(201);
  const group = await created.json() as { id: string; members: unknown[] };
  expect(group.members).toHaveLength(1);
  const patched = await write(`/scim/v2/Groups/${group.id}`, "PATCH", { Operations: [{ op: "add", path: "members", value: [{ value: "u2" }] }, { op: "remove", path: 'members[value eq "u1"]' }] });
  expect(patched.status).toBe(200);
  expect((await patched.json() as { members: Array<{ value: string }> }).members.map((member) => member.value)).toEqual(["u2"]);
  expect((await call(`/scim/v2/Groups/${group.id}`)).status).toBe(200);
  expect((await call("/scim/v2/Schemas")).status).toBe(200);
  expect((await call("/scim/v2/ResourceTypes")).status).toBe(200);
  expect((await write(`/scim/v2/Groups/${group.id}`, "DELETE")).status).toBe(204);
});

test("notification webhook signs the exact timestamp and body", async () => {
  const { db, sqlite } = createTestD1();
  sqlite.exec(`CREATE TABLE pending_event_notifications (id TEXT, rule_id TEXT, event_id TEXT, attempts INTEGER, created_at TEXT);
    CREATE TABLE notification_rules (id TEXT, enabled INTEGER, transports TEXT);
    CREATE TABLE audit_events (id TEXT, event_type TEXT, occurred_at TEXT, actor_user_id TEXT, request_path TEXT, client_ip TEXT, event_context TEXT);
    INSERT INTO pending_event_notifications VALUES ('n', 'r', 'e', 0, '2025');
    INSERT INTO notification_rules VALUES ('r', 1, '[{"kind":"webhook","url":"https://example.test/hook"}]');
    INSERT INTO audit_events VALUES ('e', 'login', '2025', NULL, '/', NULL, NULL);`);
  const secret = "notification-secret-01234567890123456789";
  const original = globalThis.fetch;
  let header = ""; let body = "";
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => { header = new Headers(init?.headers).get("X-WorkPass-Signature") ?? ""; body = String(init?.body); return new Response(null, { status: 204 }); }) as typeof fetch;
  try {
    expect((await dispatchPendingEventNotifications({ DB: db, AUTH_SECRET: secret } as Env, 1_700_000_000_000)).dispatched).toBe(1);
    const encoder = new TextEncoder();
    const root = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const derived = await crypto.subtle.sign("HMAC", root, encoder.encode("workpass:webhook:notification:v1"));
    const key = await crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(`1700000000.${body}`)));
    expect(header).toBe(`t=1700000000,v1=${Array.from(mac, (byte) => byte.toString(16).padStart(2, "0")).join("")}`);
  } finally { globalThis.fetch = original; }
});
