import { beforeAll, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2xQ";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36";
const CF = { country: "KR", region: "Seoul", city: "Seoul", asn: 4766, asOrganization: "Korea Telecom" };

describe("one entry of a person's own activity", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "activity-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  let me = "";
  let cookie = "";

  async function call(path: string, options: { method?: string; body?: unknown; headers?: Record<string, string>; signedOut?: boolean } = {}) {
    const headers: Record<string, string> = { "User-Agent": UA, "CF-Connecting-IP": "203.0.113.7", ...(cookie && !options.signedOut ? { Cookie: cookie } : {}), ...(options.method ? { Origin: ORIGIN } : {}), ...options.headers };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: options.method ?? "GET", headers, body: options.body === undefined ? undefined : JSON.stringify(options.body) });
    Object.defineProperty(request, "cf", { value: CF });
    return worker.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  }
  const event = (id: string, actor: string | null, target: string | null, context: unknown, ip = "203.0.113.7") =>
    db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context) VALUES (?, ?, ?, ?, 'mfa.totp.enroll', 'success', '/x', ?, ?)")
      .bind(id, new Date().toISOString(), actor, target, ip, JSON.stringify(context)).run();

  beforeAll(async () => {
    const migrate = { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } };
    expect((await call("/_internal/migrate", migrate)).status).toBe(200);
    expect((await call("/_internal/migrate", migrate)).status).toBe(200);
    const made = await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` }, body: { email: "admin@activity.test", name: "Admin", username: "activityadmin", password: PASSWORD } });
    me = ((await made.json()) as { user: { id: string } }).user.id;
    const login = await call("/api/auth/sign-in/username", { method: "POST", body: { username: "activityadmin", password: PASSWORD } });
    cookie = login.headers.getSetCookie().map((value) => value.split(";", 1)[0]!).join("; ");
  });

  const loginId = async () => (await db.prepare("SELECT id FROM login_history WHERE user_id = ? AND session_token_hash IS NOT NULL ORDER BY occurred_at LIMIT 1").bind(me).first<{ id: string }>())!.id;

  test("a sign-in keeps its network, and tells how the device was judged", async () => {
    const id = await loginId();
    expect(await (await call(`/api/me/activity/${id}`)).json()).toEqual({ method: "password", network: { asn: 4766, organization: "Korea Telecom" }, risk: null });

    await db.prepare("UPDATE login_history SET visitor_digest = 'dev' WHERE id = ?").bind(id).run();
    await db.prepare("INSERT INTO auth_device_observations (id, user_id, visitor_digest, occurred_at, risk_action, risk_reasons, signals) VALUES ('o', ?, 'dev', ?, 'step_up', ?, ?)")
      .bind(me, new Date().toISOString(), JSON.stringify(["vpn_detected"]), JSON.stringify({ suspectScore: 60 })).run();
    const { risk } = await (await call(`/api/me/activity/${id}`)).json() as { risk: unknown };
    expect(risk).toEqual({ level: "review", score: 40, reasons: [{ label: "VPN 감지", severity: "warning" }] });
    // Something done afterwards from the same browser and address has the same device behind it.
    await event("mine", me, me, { device: "Mac OS X Chrome", geo: { asn: "4766" } });
    expect(await (await call("/api/me/activity/mine")).json()).toMatchObject({ network: { asn: 4766 }, risk: { score: 40 } });
  });

  test("an older sign-in finds the network of its address in the audit log", async () => {
    await db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent) VALUES ('older', ?, ?, '198.51.100.9', ?)").bind(me, "2026-01-01T00:00:00.000Z", UA).run();
    expect(await (await call("/api/me/activity/older")).json()).toEqual({ method: null, network: null, risk: null });
    await event("there", me, null, { geo: { asn: "9318", asOrganization: "SK Broadband" } }, "198.51.100.9");
    expect(await (await call("/api/me/activity/older")).json()).toMatchObject({ network: { asn: 9318, organization: "SK Broadband" } });
  });

  test("what an administrator did says nothing of where they were, and is not mine to confirm", async () => {
    await event("theirs", "someone-else", me, { geo: { asn: "1", asOrganization: "Secret" } });
    expect(await (await call("/api/me/activity/theirs")).json()).toEqual({ method: null, network: null, risk: null });
    expect((await call("/api/me/activity/theirs/confirm", { method: "POST" })).status).toBe(404);
    await event("unrelated", "someone-else", "another", {});
    expect((await call("/api/me/activity/unrelated")).status).toBe(404);
  });

  test("confirming is kept, once, for the signed-in person and from this site only", async () => {
    const id = await loginId();
    expect((await call(`/api/me/activity/${id}/confirm`, { method: "POST", signedOut: true })).status).toBe(401);
    expect((await call(`/api/me/activity/${id}/confirm`, { method: "POST", headers: { Origin: "https://evil.test" } })).status).toBe(403);
    for (let round = 0; round < 2; round++) expect((await call(`/api/me/activity/${id}/confirm`, { method: "POST" })).status).toBe(200);
    expect(await (await call("/api/me/security-state")).json()).toMatchObject({ confirmedActivity: [id] });
    expect((await call("/api/me/security-state", { signedOut: true })).status).toBe(401);
  });

  test("the device list has the network, the first sign-in, and devices that signed out", async () => {
    const add = (id: string, agent: string, city: string) =>
      db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, city, country, session_token_hash, asn, as_organization) VALUES (?, ?, ?, '192.0.2.1', ?, ?, 'KR', ?, 3786, 'LG U+')")
        .bind(id, me, new Date().toISOString(), agent, city, `gone-${id}`).run();
    await add("left", "Mozilla/5.0 (iPhone) Safari/604.1", "Busan");
    await add("left-again", "Mozilla/5.0 (iPhone) Safari/604.1", "Busan");
    // The same browser and place as the session in use is not another device.
    await add("same", UA, "Seoul");
    const { sessions, signedOut } = await (await call("/api/security/sessions/overview")).json() as { sessions: Array<Record<string, unknown>>; signedOut: Array<Record<string, unknown>> };
    expect(sessions[0]).toMatchObject({ current: true, os: "Mac OS X", network: { asn: 4766, organization: "Korea Telecom" }, apps: [], riskReasons: [{ label: "VPN 감지", severity: "warning" }] });
    expect(sessions[0]!.loginId).toBe(await loginId());
    expect(signedOut).toHaveLength(1);
    expect(signedOut[0]).toMatchObject({ os: "iOS", network: { asn: 3786, organization: "LG U+" }, location: { city: "Busan" } });
  });

  test("ending a sign-in that opened apps succeeds, though rows of other tables go with it", async () => {
    await call("/api/auth/sign-in/username", { method: "POST", signedOut: true, body: { username: "activityadmin", password: PASSWORD } });
    const { sessions } = await (await call("/api/security/sessions/overview")).json() as { sessions: Array<{ id: string; current: boolean }> };
    const other = sessions.find((session) => !session.current)!;
    await db.prepare('INSERT INTO "oauthClient" (id, clientId, redirectUris) VALUES (\'c\', \'client\', \'[]\')').run();
    await db.prepare('INSERT INTO "oauthRefreshToken" (id, token, clientId, sessionId, userId, expiresAt, createdAt, scopes) VALUES (\'r\', \'t\', \'client\', ?, ?, ?, ?, \'[]\')')
      .bind(other.id, me, new Date(Date.now() + 60_000).toISOString(), new Date().toISOString()).run();
    expect((await call(`/api/security/sessions/${other.id}`, { method: "DELETE" })).status).toBe(200);
    expect((await call(`/api/security/sessions/${other.id}`, { method: "DELETE" })).status).toBe(404);
  });
});
