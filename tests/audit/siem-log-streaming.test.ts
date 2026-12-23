import { afterEach, beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import worker from "../../src/index";
import { ensureSiemSchema } from "../../src/siem/schema";
import { flushSiemStreams, formatSiemPayload, siemAdminRoutes } from "../../src/siem/streaming";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

const ORIGIN = "https://auth.example.com";
const PASSWORD = "SiemTest-7d9Kpw9zL2";
const { db, sqlite } = createTestD1();
const env = {
  DB: db,
  AUTH_SECRET: "siem-test-secret-0123456789abcdef-0123456789",
  AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true",
  MIGRATION_TOKEN: "siem-migration-token-0123456789abcdef-0123456789",
  ENABLE_ADMIN_BOOTSTRAP: "true",
  ADMIN_BOOTSTRAP_TOKEN: "siem-bootstrap-token-0123456789abcdef-0123456789",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
  AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
} as unknown as Env;
const app = new Hono<{ Bindings: Env }>();
app.route("/", siemAdminRoutes);
let adminCookie = "";
const originalFetch = globalThis.fetch;

async function callWorker(path: string, init: RequestInit = {}) {
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
}

function admin(path: string, method = "GET", body?: unknown) {
  const headers = new Headers({ Cookie: adminCookie });
  if (method !== "GET") {
    headers.set("Origin", ORIGIN);
    headers.set("Content-Type", "application/json");
  }
  return app.request(path, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }, env);
}

async function addStream(overrides: Record<string, unknown> = {}) {
  return admin("/siem-streams", "POST", {
    slug: "security-events", name: "Security events", provider: "https_jsonl",
    endpointUrl: "https://receiver.example/logs", secret: "secret-token", ...overrides,
  });
}

function event(id: string, occurredAt: string) {
  return {
    id, occurred_at: occurredAt, actor_user_id: null, target_user_id: null,
    event_type: "login", outcome: "success", request_path: "/login", client_ip: null,
    event_context: null, log_pos: 1, content_hash: null, hash_version: 1,
  };
}

beforeAll(async () => {
  expect((await callWorker("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await callWorker("/api/admin/bootstrap", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" },
    body: JSON.stringify({ email: "siem-admin@example.com", name: "SIEM Admin", username: "siemadmin", password: PASSWORD }),
  })).status).toBe(201);
  const login = await callWorker("/api/auth/sign-in/username", {
    method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json" },
    body: JSON.stringify({ username: "siemadmin", password: PASSWORD }),
  });
  expect(login.status).toBe(200);
  adminCookie = login.headers.getSetCookie().map((cookie) => cookie.split(";")[0]).join("; ");
  expect((sqlite.query('SELECT role, banned FROM "user" WHERE username = ?').get("siemadmin") as { role: string; banned: number }))
    .toMatchObject({ role: "admin", banned: 0 });
  await ensureSiemSchema(env);
});

afterEach(() => { globalThis.fetch = originalFetch; });

describe("SIEM log streaming", () => {
  test("formats Splunk HEC, Datadog, Sentinel SharedKey, and JSONL payloads", async () => {
    const one = event("evt-1", "2025-01-02T03:04:05.000Z");
    const splunk = await formatSiemPayload("splunk_hec", [one], "splunk-token", null);
    expect(splunk.headers).toEqual({ Authorization: "Splunk splunk-token", "Content-Type": "application/json" });
    expect(JSON.parse(splunk.body)).toEqual({ time: 1735787045, host: "workpass", source: "workpass:audit", sourcetype: "_json", event: one });

    const datadog = await formatSiemPayload("datadog", [one], "dd-key", null);
    expect(datadog.headers).toEqual({ "DD-API-KEY": "dd-key", "Content-Type": "application/json" });
    expect(JSON.parse(datadog.body)).toEqual([{ ddsource: "workpass", service: "workpass-idp", message: "login", status: "info", timestamp: Date.parse(one.occurred_at), audit: one }]);

    const sharedKey = btoa("sentinel-shared-key");
    const now = new Date("2025-01-02T03:04:05.000Z");
    const sentinel = await formatSiemPayload("sentinel", [one], sharedKey, "workspace-123", now);
    const stringToSign = `POST\n${new TextEncoder().encode(sentinel.body).byteLength}\napplication/json\nx-ms-date:${now.toUTCString()}\n/api/logs`;
    const cryptoKey = await crypto.subtle.importKey("raw", new TextEncoder().encode("sentinel-shared-key"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const expectedSignature = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(stringToSign)))));
    expect(sentinel.headers).toEqual({ "Content-Type": "application/json", "Content-Length": String(new TextEncoder().encode(sentinel.body).byteLength), "x-ms-date": now.toUTCString(), "Log-Type": "WorkPassAudit", Authorization: `SharedKey workspace-123:${expectedSignature}` });
    expect(JSON.parse(sentinel.body)).toEqual([one]);

    const jsonl = await formatSiemPayload("https_jsonl", [one], "jsonl-secret", null);
    expect(jsonl.body).toBe(JSON.stringify(one));
    expect(jsonl.headers).toEqual({ Authorization: "Bearer jsonl-secret", "Content-Type": "application/x-ndjson", "X-WorkPass-Signature": expect.any(String) });
  });

  test("advances the cursor across batches without redelivering events", async () => {
    await db.prepare("DELETE FROM audit_siem_streams").run();
    await db.prepare("DELETE FROM audit_events").run();
    expect((await addStream({ enabled: true })).status).toBe(201);
    await db.prepare("DELETE FROM audit_events").run();
    for (const row of [event("evt-1", "2025-01-01T00:00:00.000Z"), event("evt-2", "2025-01-02T00:00:00.000Z"), event("evt-3", "2025-01-03T00:00:00.000Z")]) {
      await db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context, log_pos, content_hash, hash_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(row.id, row.occurred_at, row.actor_user_id, row.target_user_id, row.event_type, row.outcome, row.request_path, row.client_ip, row.event_context, row.log_pos, row.content_hash, row.hash_version).run();
    }
    const delivered: string[] = [];
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      delivered.push(...(init?.body as string).split("\n").map((line) => JSON.parse(line).id));
      return new Response(null, { status: 200 });
    }) as typeof fetch;
    expect(await flushSiemStreams(env, { slug: "security-events", batchSize: 2 })).toEqual({ streamsProcessed: 1, eventsDelivered: 2, errors: 0 });
    expect(await flushSiemStreams(env, { slug: "security-events", batchSize: 2 })).toEqual({ streamsProcessed: 1, eventsDelivered: 1, errors: 0 });
    expect(delivered).toEqual(["evt-1", "evt-2", "evt-3"]);
    expect(sqlite.query("SELECT cursor_event_id, delivered_count FROM audit_siem_streams WHERE slug = ?").get("security-events")).toEqual({ cursor_event_id: "evt-3", delivered_count: 3 });
  });

  test("keeps a failed batch for retry and increments failed_count", async () => {
    await db.prepare("DELETE FROM audit_siem_streams").run();
    await db.prepare("DELETE FROM audit_events").run();
    await addStream({ enabled: true });
    await db.prepare("DELETE FROM audit_events").run();
    const row = event("evt-retry", "2025-02-01T00:00:00.000Z");
    await db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context, log_pos, content_hash, hash_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(row.id, row.occurred_at, row.actor_user_id, row.target_user_id, row.event_type, row.outcome, row.request_path, row.client_ip, row.event_context, row.log_pos, row.content_hash, row.hash_version).run();
    globalThis.fetch = (async () => new Response(null, { status: 503 })) as typeof fetch;
    expect(await flushSiemStreams(env, { slug: "security-events" })).toEqual({ streamsProcessed: 1, eventsDelivered: 0, errors: 1 });
    expect(sqlite.query("SELECT cursor_event_id, failed_count FROM audit_siem_streams WHERE slug = ?").get("security-events")).toEqual({ cursor_event_id: null, failed_count: 1 });
    globalThis.fetch = (async () => new Response(null, { status: 200 })) as typeof fetch;
    expect(await flushSiemStreams(env, { slug: "security-events" })).toEqual({ streamsProcessed: 1, eventsDelivered: 1, errors: 0 });
    expect((sqlite.query("SELECT cursor_event_id FROM audit_siem_streams WHERE slug = ?").get("security-events") as { cursor_event_id: string }).cursor_event_id).toBe("evt-retry");
  });

  test("rejects origin changes without a new secret and private endpoints", async () => {
    await db.prepare("DELETE FROM audit_siem_streams").run();
    expect((await addStream()).status).toBe(201);
    const originChange = await admin("/siem-streams/security-events", "PUT", { name: "Security events", provider: "https_jsonl", endpointUrl: "https://other.example/logs" });
    expect(originChange.status).toBe(400);
    const privateEndpoint = await addStream({ slug: "private-sink", endpointUrl: "https://127.0.0.1/logs" });
    expect(privateEndpoint.status).toBe(400);
  });

  test("requires disabling a stream before deletion", async () => {
    await db.prepare("DELETE FROM audit_siem_streams").run();
    expect((await addStream({ enabled: true })).status).toBe(201);
    expect((await admin("/siem-streams/security-events", "DELETE")).status).toBe(409);
  });
});
