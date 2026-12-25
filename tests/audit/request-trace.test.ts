import { beforeAll, describe, expect, spyOn, test } from "bun:test";
import { auditContentHash, verifyAuditEventChain } from "../../src/audit/store";
import { AUDIT_TRACE_SQL, generateTraceId } from "../../src/audit/trace-code";
import { clientNetwork, recordedPath } from "../../src/audit/trace-response";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import worker from "../../src/index";
import { authorizeAnswerFor } from "../../src/pages/sign-in";
import { getOpaqueConfig, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const TRACE_PATTERN = /^WP-[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{4}(?:-[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{4}){2}$/;
const PASSWORD = "Trace-7d9Kpw9zL2xQ";
const TOKEN = "secret-token-from-a-failed-query";
const EMAIL = "private@example.test";
const d1Error = () => new Error(`D1_ERROR: no such column: hidden | ${TOKEN} ${EMAIL}`);

function environment(DB: D1Database): Env {
  return {
    DB, AUTH_SECRET: "request-trace-secret-0123456789abcdef-0123456", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(6))),
  } as Env;
}

function send(env: Env, path: string, init: RequestInit = {}, jobs: Promise<unknown>[] = []) {
  const execution = { waitUntil: (job: Promise<unknown>) => jobs.push(job), passThroughOnException() {} } as unknown as ExecutionContext;
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), env, execution);
}

async function validKe1(): Promise<string> {
  const client = new OpaqueClient(getOpaqueConfig(OpaqueID.OPAQUE_P256), ScryptMemHardFn);
  const ke1 = await client.authInit("anything");
  if (ke1 instanceof Error) throw ke1;
  return Buffer.from(ke1.serialize()).toString("base64url");
}

function jsonRequest(body: unknown, method = "POST", headers: Record<string, string> = {}): RequestInit {
  return { method, headers: { Origin: ORIGIN, "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) };
}

function traceId(response: Response): string {
  const code = response.headers.get("X-Trace-Id");
  expect(code).toMatch(TRACE_PATTERN);
  return code!;
}

function failingQuery(db: D1Database, matches: (sql: string) => boolean): D1Database {
  return { ...db, prepare(sql: string) { if (matches(sql)) throw d1Error(); return db.prepare(sql); } };
}

describe("Worker request tracing", () => {
  const { db, sqlite } = createTestD1();
  const env = environment(db);
  let adminCookie = "";
  let userCookie = "";
  const cookies = (response: Response) => response.headers.getSetCookie().map((cookie) => cookie.split(";")[0]).join("; ");
  const audit = (query: string, cookie = adminCookie) => send(env, `/api/admin/audit-events${query}`, { headers: { Cookie: cookie } });

  beforeAll(async () => {
    expect((await send(env, "/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    const old = {
      id: "pre-trace-v1", occurred_at: new Date().toISOString(), actor_user_id: null, target_user_id: null,
      event_type: "test.pre_trace", outcome: "success" as const, request_path: "/previous",
    };
    await db.prepare(`INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type,
      outcome, request_path, log_pos, hash_version, content_hash)
      VALUES (?, ?, NULL, NULL, ?, ?, ?, (SELECT COALESCE(MAX(log_pos), 0) + 1 FROM audit_events), 1, ?)`)
      .bind(old.id, old.occurred_at, old.event_type, old.outcome, old.request_path, await auditContentHash(old, 1)).run();
    expect((await send(env, "/api/admin/bootstrap", jsonRequest({ name: "Trace Admin", email: "admin@trace.test", username: "traceadmin", password: PASSWORD },
      "POST", { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` }))).status).toBe(201);
    const signedIn = await send(env, "/api/auth/sign-in/username", jsonRequest({ username: "traceadmin", password: PASSWORD }));
    expect(signedIn.status).toBe(200);
    adminCookie = cookies(signedIn);
    const created = await send(env, "/api/auth/admin/create-user", jsonRequest({ name: "Trace User", email: "user@trace.test", password: PASSWORD }, "POST", { Cookie: adminCookie }));
    expect(created.ok).toBe(true);
    const user = await send(env, "/api/auth/sign-in/email", jsonRequest({ email: "user@trace.test", password: PASSWORD }));
    expect(user.status).toBe(200);
    userCookie = cookies(user);
  });

  test("generates distinct Crockford codes and sends them on success, rejection and redirect", async () => {
    const generated = Array.from({ length: 4096 }, generateTraceId);
    expect(generated.every((id) => TRACE_PATTERN.test(id))).toBe(true);
    expect(new Set(generated).size).toBe(generated.length);

    const injected = "WP-0000-0000-0000";
    const health = await send(env, "/health", { headers: { "X-Trace-Id": injected } });
    expect(health.status).toBe(200);
    expect(traceId(health)).not.toBe(injected);
    expect(await health.json()).toEqual({ status: "ok", runtime: "cloudflare-workers" });
    const notFound = await send(env, "/unknown-trace-test-path");
    expect(notFound.status).toBe(404);
    expect(traceId(notFound)).not.toBe(traceId(health));
    const redirect = await send(env, "/auth/login");
    expect(redirect.status).toBe(302);
    expect(redirect.headers.get("Location")).toContain("/oauth2/v1/authorize?");
    expect(redirect.headers.getSetCookie().length).toBe(1);
    expect(traceId(redirect)).not.toBe(traceId(health));
  });

  test("a thrown error is searchable by code with a sanitized reason and no query string", async () => {
    const jobs: Promise<unknown>[] = [];
    const log = spyOn(console, "error").mockImplementation(() => {});
    const broken = { ...env, DB: failingQuery(db, (sql) => sql.includes("FROM app_settings")) };
    try {
      const response = await send(broken, `/api/config/login?token=${TOKEN}`, { headers: {
        "cf-connecting-ip": "203.0.113.8", "cf-ray": "91fdc24730d2a101-ICN",
      } }, jobs);
      expect(response.status).toBe(500);
      const trace = traceId(response);
      expect(await response.json()).toEqual({ error: "Internal server error", traceId: trace });
      await Promise.all(jobs);
      const found = await audit(`?trace=${trace}`);
      expect(found.status).toBe(200);
      const { events } = await found.json() as { events: Array<{ id: string; event_context: string }> };
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ traceId: trace, event_type: "system.request.failed", request_path: "/api/config/login", outcome: "failure" });
      const details = { traceId: trace, status: 500, method: "GET", errorName: "Error", reason: "sqlite_schema", cfRay: "91fdc24730d2a101-ICN" };
      expect(JSON.parse(events[0]!.event_context)).toEqual({ ...details, origin: { kind: "anonymous" } });
      expect(log.mock.calls).toEqual([["Worker request failed", { ...details, path: "/api/config/login", stack: expect.any(Array) }]]);
      const { stack } = log.mock.calls[0]![1] as { stack: string[] };
      expect(stack.length).toBeGreaterThan(0);
      for (const frame of stack) expect(frame).toMatch(/^at .*:\d+:\d+\)?$/);
      expect(JSON.stringify([events, log.mock.calls])).not.toContain(TOKEN);
      expect(JSON.stringify([events, log.mock.calls])).not.toContain(EMAIL);
    } finally {
      log.mockRestore();
    }
  });

  test("both audit events match one code with or without the index, and old and new rows verify", async () => {
    const jobs: Promise<unknown>[] = [];
    const broken = { ...env, DB: failingQuery(db, (sql) => sql.startsWith("INSERT INTO app_settings")) };
    const response = await send(broken, "/api/admin/settings/login.allow_passkey", jsonRequest({ value: "off" }, "PUT", {
      Cookie: adminCookie, "cf-connecting-ip": "203.0.113.9",
    }), jobs);
    expect(response.status).toBe(500);
    const trace = traceId(response);
    const body = await response.json() as { traceId: string; eventId: string };
    expect(body).toMatchObject({ error: "Operation failed", traceId: trace });
    await Promise.all(jobs);

    const compact = trace.toLowerCase().replaceAll("-", "");
    const spaced = trace.toLowerCase().replaceAll("-", " ");
    const plan = sqlite.prepare(`EXPLAIN QUERY PLAN SELECT id FROM audit_events WHERE ${AUDIT_TRACE_SQL} = ?`);
    expect(JSON.stringify(plan.all(trace))).toContain("audit_events_trace_idx");
    plan.finalize();
    for (const filter of [`trace=${compact}`, `trace=${encodeURIComponent(spaced)}`, `query=${encodeURIComponent(`trace = "${spaced}"`)}`]) {
      const result = await audit(`?${filter}`);
      expect(result.status).toBe(200);
      const { events } = await result.json() as { events: Array<{ traceId: string; event_type: string; event_context: string }> };
      expect(events.map((event) => event.event_type).sort()).toEqual(["admin.setting.updated", "system.request.failed"]);
      expect(events.every((event) => event.traceId === trace && JSON.parse(event.event_context).traceId === trace)).toBe(true);
    }
    const detail = await audit(`/${body.eventId}`);
    expect(await detail.json()).toMatchObject({ event: { traceId: trace } });
    expect(await (await audit("/pre-trace-v1")).json()).toMatchObject({ event: { traceId: null, event_context: null } });
    expect(await verifyAuditEventChain(env)).toMatchObject({ verified: true, complete: true });

    sqlite.exec("DROP INDEX audit_events_trace_idx");
    try {
      const result = await audit(`?trace=${compact}`);
      expect(result.status).toBe(200);
      expect((await result.json() as { events: unknown[] }).events).toHaveLength(2);
    } finally {
      await ensureApplicationTables(env);
    }

    for (const filter of ["trace=", "trace=WP-0123-4567-89IO", `query=${encodeURIComponent('trace = "too-short"')}`]) {
      const result = await audit(`?${filter}`);
      expect(result.status).toBe(400);
      expect(await result.json()).toMatchObject({ error: "추적 코드 형식을 확인해 주세요." });
    }
    expect((await audit(`?trace=${trace}`, userCookie)).status).toBe(403);
    expect((await audit(`?trace=${trace}`, "")).status).toBe(401);
    expect((await audit(`/${body.eventId}`, userCookie)).status).toBe(403);
  });

  test("application and protocol 5xx responses keep their respective body contracts", async () => {
    const jobs: Promise<unknown>[] = [];
    const application = await send(env, "/api/mfa/duo/verify", jsonRequest({}), jobs);
    expect(application.status).toBe(503);
    expect(await application.json()).toEqual({ error: "Duo secondary authentication is not configured", traceId: traceId(application) });

    const scimToken = "inbound-trace-token-0123456789abcdef";
    let firstAuditInsert = true;
    const protocolEnv = {
      ...env, ENABLE_DEVICE_FLOW: "true", ENABLE_SSF_RECEIVER: "true", SSF_MANAGEMENT_TOKEN: TOKEN,
      SSF_STREAMS: "invalid JSON", ENABLE_INBOUND_SCIM: "true", INBOUND_SCIM_BEARER_TOKEN: scimToken,
      DB: failingQuery(db, (sql) => {
        if (firstAuditInsert && sql.startsWith("INSERT INTO audit_events")) {
          firstAuditInsert = false;
          return true;
        }
        return false;
      }),
    };
    const scim = await send(protocolEnv, "/scim/v2/Users", jsonRequest({ userName: "provision@trace.test", displayName: "New User" }, "POST", { Authorization: `Bearer ${scimToken}` }), jobs);
    expect(scim.status).toBe(503);
    traceId(scim);
    expect(await scim.json()).toEqual({ error: "Audit event could not be recorded" });

    const oauthEnv = { ...protocolEnv, DB: failingQuery(db, (sql) => sql.includes("fingerprint_lookup_limits")) };
    for (const [path, body, bindings, init] of [
      ["/api/auth/oauth2/device/authorize", { error: "temporarily_unavailable" }, oauthEnv, jsonRequest({})],
      ["/saml/metadata", { error: "SAML single sign-on is not available" }, env, {}],
      ["/wsfed/metadata", { error: "WS-Federation single sign-on is not available" }, env, {}],
      ["/api/ssf/streams", { error: "SSF_STREAMS is not configured" }, protocolEnv, { headers: { Authorization: `Bearer ${TOKEN}` } }],
    ] as const) {
      const response = await send(bindings, path, init, jobs);
      expect(response.status).toBe(503);
      traceId(response);
      expect(await response.json()).toEqual(body);
    }
    await Promise.all(jobs);
  });

  test("caught OPAQUE start failures keep the same public body for known and unknown users", async () => {
    const jobs: Promise<unknown>[] = [];
    const broken = { ...env, DB: failingQuery(db, (sql) => sql.includes("opaque_server_material")) };
    for (const email of ["admin@trace.test", "absent@trace.test"]) {
      const response = await send(broken, "/api/opaque/auth/start", jsonRequest({ username: email, ke1: await validKe1() }, "POST", {
        "cf-connecting-ip": "203.0.113.10",
      }), jobs);
      expect(response.status).toBe(503);
      const trace = traceId(response);
      expect(await response.json()).toEqual({ error: "Sign-in is temporarily unavailable", traceId: trace });
      await Promise.all(jobs);
      const result = await audit(`?trace=${trace}`);
      const { events } = await result.json() as { events: Array<{ event_context: string }> };
      expect(events).toHaveLength(1);
      expect(JSON.parse(events[0]!.event_context)).toMatchObject({ status: 503, reason: "opaque_auth_start: sqlite_schema" });
    }
  });

  test("a malformed first message stays a refusal and is not a failure", async () => {
    const response = await send(env, "/api/opaque/auth/start", jsonRequest({ username: "admin@trace.test", ke1: "AA" }, "POST", { "cf-connecting-ip": "203.0.113.13" }));
    expect(response.status).toBe(400);
  });

  test("the code on the error page leads to the recorded request", async () => {
    const jobs: Promise<unknown>[] = [];
    const response = await send(env, "/sign-in?client_id=x", { headers: { Accept: "text/html", "cf-connecting-ip": "203.0.113.14" } }, jobs);
    const page = new URL(response.headers.get("Location")!);
    expect([page.pathname, page.searchParams.get("code")]).toEqual(["/error", "invalid_request"]);
    await Promise.all(jobs);
    const { events } = await (await audit(`?trace=${page.searchParams.get("trace")}`)).json() as { events: Array<{ event_context: string }> };
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ event_type: "system.request.failed", request_path: "/sign-in" });
    expect(JSON.parse(events[0]!.event_context)).toMatchObject({ reason: "page_invalid_request" });
  });

  test("only a refusal without a next step becomes the error page", async () => {
    const person = new Request(`${ORIGIN}/oauth2/v1/authorize`, { headers: { Accept: "text/html" } });
    const json = (status: number, body: unknown = { error: "access_denied" }) => Response.json(body, { status });
    const kind = async (request: Request, response: Response) => {
      const answer = await authorizeAnswerFor(request, env, response);
      return answer === response ? null : new URL(answer.headers.get("Location")!).searchParams.get("code");
    };
    expect(await kind(person, json(403))).toBe("access_denied");
    expect(await kind(person, json(400))).toBe("invalid_request");
    expect(await kind(person, json(503))).toBe("server_error");
    expect(await kind(person, json(401))).toBe("request_expired");
    expect(await kind(new Request(person.url, { headers: { Accept: "application/json, text/html;q=0.1" } }), json(403))).toBeNull();
    expect(await kind(person, json(403, { error: "x", required: true, methods: ["totp"] }))).toBeNull();
    expect(await kind(person, Response.redirect(`${ORIGIN}/sign-in`, 302))).toBeNull();
    expect(await kind(new Request(person.url, { headers: { Accept: "application/json" } }), json(403))).toBeNull();
  });

  test("rejected credentials and silent OAuth refusals are not recorded as failures", async () => {
    const jobs: Promise<unknown>[] = [];
    const log = spyOn(console, "error").mockImplementation(() => {});
    try {
      const rejected = await send(env, "/api/opaque/auth/finish", jsonRequest({ transcriptId: "unknown", ke3: "AA" }, "POST", {
        "cf-connecting-ip": "203.0.113.12",
      }), jobs);
      expect(rejected.status).toBe(401);
      const silent = await send(env, "/api/auth/error?error=login_required", { headers: { "cf-connecting-ip": "203.0.113.12" } }, jobs);
      await Promise.all(jobs);
      for (const response of [rejected, silent]) {
        const { events } = await (await audit(`?trace=${traceId(response)}`)).json() as { events: Array<{ event_type: string }> };
        expect(events.filter((event) => event.event_type === "system.request.failed")).toEqual([]);
      }
      expect(log.mock.calls.filter(([line]) => line === "Worker request failed")).toEqual([]);
    } finally {
      log.mockRestore();
    }
  });

  test("the OAuth error page is searchable using its own response trace", async () => {
    const jobs: Promise<unknown>[] = [];
    const response = await send(env, `/api/auth/error?error=server_error&error_description=${TOKEN}`, {
      headers: { "cf-connecting-ip": "203.0.113.11" },
    }, jobs);
    expect([200, 302]).toContain(response.status);
    const trace = traceId(response);
    await Promise.all(jobs);
    const { events } = await (await audit(`?trace=${trace}`)).json() as { events: Array<{ event_context: string }> };
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ request_path: "/api/auth/error", outcome: "failure" });
    expect(JSON.parse(events[0]!.event_context)).toMatchObject({ traceId: trace, reason: "server_error", errorName: "OAuthError" });
    expect(JSON.stringify(events)).not.toContain(TOKEN);
  });

  test("credentials in a path are recorded as the route's shape", async () => {
    expect(recordedPath("/api/admin/accounts/3f0c8a52-7d0e-4b0e-9a55-0c9a6b1f2d3e/invitations/abc/deliver"))
      .toBe("/api/admin/accounts/3f0c8a52-7d0e-4b0e-9a55-0c9a6b1f2d3e/invitations/:token/deliver");
    expect(recordedPath("/api/password/breach-range/A1B2C")).toBe("/api/password/breach-range/:prefix");
    expect(recordedPath("/api/x/Zk3JtqP0vX8mN2bL5cR7dW1s")).toBe("/api/x/:value");
    expect(recordedPath("/api/auth/oauth2/authorize")).toBe("/api/auth/oauth2/authorize");
    const jobs: Promise<unknown>[] = [];
    const log = spyOn(console, "error").mockImplementation(() => {});
    try {
      const broken = { ...env, DB: failingQuery(db, (sql) => !/fingerprint_lookup_limits|audit_/.test(sql)) };
      const response = await send(broken, `/api/admin/accounts/a/invitations/${TOKEN}/deliver`, jsonRequest({}, "POST", { "cf-connecting-ip": "203.0.113.20" }), jobs);
      expect(response.status).toBeGreaterThanOrEqual(500);
      await Promise.all(jobs);
      const { events } = await (await audit(`?trace=${traceId(response)}`)).json() as { events: Array<{ request_path: string }> };
      expect(events.map((event) => event.request_path)).toContain("/api/admin/accounts/a/invitations/:token/deliver");
      expect(JSON.stringify([events, log.mock.calls])).not.toContain(TOKEN);
    } finally {
      log.mockRestore();
    }
  });

  test("broken addresses opened from one network cannot hide a server failure", async () => {
    expect(clientNetwork("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1:2::/64");
    expect(clientNetwork("2001:0db8:1::9")).toBe("2001:db8:1:0::/64");
    expect(clientNetwork("::1")).toBe("0:0:0:0::/64");
    expect(clientNetwork("::ffff:192.0.2.7")).toBe("192.0.2.7");
    expect(clientNetwork("192.0.2.7")).toBe("192.0.2.7");
    const limitedDb = createTestD1().db;
    const isolated = environment(limitedDb);
    await ensureApplicationTables(isolated);
    const clock = spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    const log = spyOn(console, "error").mockImplementation(() => {});
    const jobs: Promise<unknown>[] = [];
    const count = async (path: string) => (await limitedDb.prepare("SELECT COUNT(*) AS total FROM audit_events WHERE event_type = 'system.request.failed' AND request_path = ?")
      .bind(path).first<{ total: number }>())?.total;
    try {
      const open = (ip: string) => send(isolated, "/sign-in?client_id=x", { headers: { Accept: "text/html", "cf-connecting-ip": ip } }, jobs);
      for (let i = 1; i <= 20; i++) await open(`2001:db8:1:2::${i}`);
      await Promise.all(jobs.splice(0));
      expect(await count("/sign-in")).toBe(5);
      for (let i = 0; i < 310; i++) await open(`2001:db8:2:${i.toString(16)}::1`);
      await Promise.all(jobs.splice(0));
      expect(await count("/sign-in")).toBeLessThanOrEqual(300);
      const real = await send(isolated, "/api/mfa/duo/verify", jsonRequest({}, "POST", { "cf-connecting-ip": "2001:db8:1:2::1" }), jobs);
      expect(real.status).toBe(503);
      await Promise.all(jobs.splice(0));
      expect(await count("/api/mfa/duo/verify")).toBe(1);
    } finally {
      clock.mockRestore();
      log.mockRestore();
    }
  });

  test("a bad authorize visit is recorded once, under the code the page shows", async () => {
    const jobs: Promise<unknown>[] = [];
    const headers = { Accept: "text/html", "cf-connecting-ip": "203.0.113.21" };
    const first = await send(env, "/oauth2/v1/authorize?client_id=nobody&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fx.test%2Fcb", { headers }, jobs);
    const next = new URL(first.headers.get("Location")!, ORIGIN);
    expect(next.pathname).toBe("/api/auth/error");
    const second = await send(env, `${next.pathname}${next.search}`, { headers }, jobs);
    await Promise.all(jobs);
    const total = async (code: string) => (await (await audit(`?trace=${code}&eventPrefix=system.`)).json() as { events: unknown[] }).events.length;
    expect(await total(traceId(first))).toBe(0);
    expect(new URL(second.headers.get("Location")!).searchParams.get("trace")).toBe(traceId(second));
    expect(await total(traceId(second))).toBe(1);
  });

  test("D1 errors during recording do not hold the response open", async () => {
    const jobs: Promise<unknown>[] = [];
    let rejectBudget!: (error: Error) => void;
    const pending = new Promise((_, reject) => { rejectBudget = reject; });
    const broken = { ...env, DB: { ...db, prepare(sql: string) {
      if (sql.includes("fingerprint_lookup_limits")) return { bind: () => ({ first: () => pending }) } as unknown as D1PreparedStatement;
      throw d1Error();
    } } };
    const log = spyOn(console, "error").mockImplementation(() => {});
    try {
      const response = await send(broken, "/api/config/login", {}, jobs);
      const trace = traceId(response);
      expect(response.status).toBe(500);
      expect(await response.json()).toMatchObject({ traceId: trace });
      expect(jobs).toHaveLength(1);
      expect(log.mock.calls[0]?.[1]).toMatchObject({ traceId: trace, reason: "sqlite_schema" });
    } finally {
      rejectBudget(d1Error());
      await Promise.all(jobs);
      log.mockRestore();
    }
  });

  test("server failures have a client and a global budget, and every one is logged", async () => {
    const limitedDb = createTestD1().db;
    const isolated = environment(limitedDb);
    await ensureApplicationTables(isolated);
    const log = spyOn(console, "error").mockImplementation(() => {});
    const clock = spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    const fail = async (ip: string) => {
      const jobs: Promise<unknown>[] = [];
      const response = await send(isolated, "/api/mfa/duo/verify", jsonRequest({}, "POST", {
        "cf-connecting-ip": ip, "x-forwarded-for": crypto.randomUUID(),
      }), jobs);
      expect(response.status).toBe(503);
      traceId(response);
      await Promise.all(jobs);
    };
    const count = async (ip?: string) => (await limitedDb.prepare(`SELECT COUNT(*) AS total FROM audit_events
      WHERE event_type = 'system.request.failed'${ip ? " AND client_ip = ?" : ""}`).bind(...(ip ? [ip] : [])).first<{ total: number }>())?.total;
    try {
      const ip = "192.0.2.1";
      await Promise.all(Array.from({ length: 8 }, () => fail(ip)));
      expect(await count(ip)).toBe(5);
      await Promise.all(Array.from({ length: 110 }, (_, i) => fail(`198.51.100.${i + 1}`)));
      expect(await count()).toBe(100);
      expect(log).toHaveBeenCalledTimes(118);
      clock.mockReturnValue(Date.now() + 60_000);
      await fail(ip);
      expect(await count(ip)).toBe(6);
      expect(await count()).toBe(101);
    } finally {
      clock.mockRestore();
      log.mockRestore();
    }
  });
});
