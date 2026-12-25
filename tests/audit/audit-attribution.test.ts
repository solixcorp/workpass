import { beforeAll, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import { auditClientOf } from "../../src/audit/client";
import { enrichAuditPage, type AuditRow } from "../../src/audit/event-details";
import { auditContentHash, insertAuditEvent, verifyAuditEventChain } from "../../src/audit/store";
import { resolveAuditResources } from "../../src/audit/targets";
import { harness, ORIGIN } from "../security/hardening-harness";

const UA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
const SCIM_TOKEN = "test-inbound-provisioning-key-at-least-32-characters";
const DAY = (day: number) => `2025-05-${String(day).padStart(2, "0")}T00:00:00.000Z`;

describe("audit attribution", () => {
  const h = harness({ ENABLE_INBOUND_SCIM: "true", INBOUND_SCIM_BEARER_TOKEN: SCIM_TOKEN });
  let adminId: string;
  let userId: string;

  beforeAll(async () => {
    adminId = await h.setup("auditperson");
    const created = await h.admin.call("/api/admin/users", { method: "POST", body: { name: "Target", email: "audit-target@harden.test", sendEmail: false } });
    expect(created.status).toBe(201);
    userId = (await created.json() as { user: { id: string } }).user.id;
  });

  const latest = async (type: string) => {
    const row = await h.db.prepare("SELECT * FROM audit_events WHERE event_type = ? ORDER BY log_pos DESC LIMIT 1").bind(type).first<AuditRow>();
    expect(row).not.toBeNull();
    return { row: row!, context: JSON.parse(row!.event_context!) };
  };

  test("verified own session, privileged changes and impersonation are distinct", async () => {
    const cookie = [...h.admin.jar].find(([key]) => key.endsWith("workpass-browser"))?.[1];
    const token = h.admin.token();
    expect(cookie).toBeTruthy();
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Own session" }, headers: { "user-agent": UA, "cf-connecting-ip": "203.0.113.7" } })).status).toBe(200);
    const { row, context } = await latest("identity.user.self_profile_update");
    expect(context.origin).toEqual({ kind: "person" });
    expect(context.client).toMatchObject({ browser: "Chrome", browserVersion: "131", os: "Android", osVersion: null, kind: "phone" });
    expect(context.auditLink.browserDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(row.event_context).not.toContain(token);
    expect(row.event_context).not.toContain(cookie!);
    const detail = await (await h.admin.call(`/api/admin/audit-events/${row.id}`)).text();
    expect(detail).not.toContain(context.auditLink.browserDigest);
    expect(detail).not.toContain(context.auditLink.sessionHash);
    expect(detail).not.toContain(token);
    expect(detail).not.toContain(cookie!);
    expect(JSON.parse(detail).event).toMatchObject({ origin: { kind: "person" }, knownDevice: { kind: "browser" }, login: { method: "password" }, unusual: { address: true, device: false } });

    expect((await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId }, headers: { "user-agent": UA } })).status).toBe(200);
    expect((await latest("identity.user.impersonate.success_or_failure")).context.origin).toEqual({ kind: "admin" });
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "By proxy" } })).status).toBe(200);
    const proxy = await latest("identity.user.self_profile_update");
    expect(proxy.context.origin).toEqual({ kind: "impersonation", id: adminId });
    expect(proxy.context.auditLink).toBeUndefined();
    expect((await h.admin.call(`/api/admin/audit-events/${proxy.row.id}`)).status).toBe(403);
    expect((await h.admin.call("/api/auth/admin/stop-impersonating", { method: "POST", body: {} })).status).toBe(200);
    expect((await h.browser().call("/api/admin/audit-events")).status).toBe(401);
  });

  test("OAuth and SCIM name authenticated clients, even with a forged browser string", async () => {
    const clientResponse = await h.admin.call("/api/admin/oidc-clients", { method: "POST", body: { name: "Audit batch", applicationType: "service", scopes: ["reports.read"] } });
    expect(clientResponse.status).toBe(201);
    const { client, clientSecret } = await clientResponse.json() as { client: { clientId: string }; clientSecret: string };
    expect((await h.admin.call("/api/admin/applications", { method: "POST", body: { slug: "audit-batch", name: "Audit batch", protocol: "oidc", binding: client.clientId } })).status).toBe(201);
    await h.db.prepare('UPDATE "oauthClient" SET disabled = 0 WHERE clientId = ?').bind(client.clientId).run();
    await h.db.prepare("UPDATE applications SET enabled = 1 WHERE slug = 'audit-batch'").run();
    const exchange = (secret: string) => worker.fetch(new Request(`${ORIGIN}/api/auth/oauth2/token`, {
      method: "POST", headers: { Authorization: `Basic ${btoa(`${client.clientId}:${secret}`)}`, "user-agent": UA },
      body: new URLSearchParams({ grant_type: "client_credentials", scope: "reports.read" }),
    }), h.env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
    expect((await exchange(clientSecret)).status).toBe(200);
    const oauth = await latest("oauth.token.issue_or_refresh");
    expect(oauth.context.origin).toEqual({ kind: "client", id: client.clientId });
    expect(oauth.row.event_context).not.toContain(clientSecret);
    const publicEvent = await (await h.admin.call(`/api/admin/audit-events/${oauth.row.id}`)).json() as { event: { origin: unknown } };
    expect(publicEvent.event.origin).toMatchObject({ kind: "client", name: "Audit batch" });
    expect((await exchange("invalid")).status).toBe(401);
    expect((await latest("oauth.token.issue_or_refresh")).context.origin).toEqual({ kind: "anonymous" });

    const scim = await h.browser().call("/scim/v2/Users", { method: "POST", headers: { Authorization: `Bearer ${SCIM_TOKEN}`, "user-agent": UA },
      body: { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "scim-log@harden.test", displayName: "Provisioned", emails: [{ value: "scim-log@harden.test", primary: true }] } });
    expect(scim.status).toBe(201);
    const provisioned = await latest("scim.inbound.user.create");
    expect(provisioned.context.origin).toMatchObject({ kind: "client", id: "scim-inbound" });
    expect(provisioned.row.event_context).not.toContain(SCIM_TOKEN);
  });

  test("a failed sign-in is anonymous, and a background event is system", async () => {
    const forged = await h.browser().call("/api/auth/sign-in/username", { method: "POST", body: { username: "auditperson", password: "wrong" }, headers: { "user-agent": UA, cookie: `better-auth.session_token=${h.admin.token()}.forged` } });
    expect(forged.status).toBe(401);
    expect((await latest("authentication.username.success_or_failure")).context.origin).toEqual({ kind: "anonymous" });
    await insertAuditEvent(h.env, { id: "job-no-request", actor_user_id: null, target_user_id: null, event_type: "test.job", outcome: "success", request_path: "/scheduled" });
    expect((await latest("test.job")).context.origin).toEqual({ kind: "system" });
  });

  test("history is bounded by event time, scoped to the actor and one fixed-size D1 batch", async () => {
    const browser = "a".repeat(64), hash = "b".repeat(64), visitor = "c".repeat(64);
    const ip = "1.1.1.1";
    for (const [id, actor, day] of [["before", adminId, 1], ["visit", adminId, 2], ["after", adminId, 5], ["other", userId, 1]] as const) {
      await h.db.prepare("INSERT INTO login_history (id, user_id, browser_digest, session_token_hash, visitor_digest, ip, occurred_at, method) VALUES (?, ?, ?, ?, ?, ?, ?, 'passkey')")
        .bind(id, actor, id === "other" ? null : browser, id === "visit" ? hash : null, visitor, ip, DAY(day)).run();
    }
    await h.db.prepare("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .bind("trusted-audit", adminId, visitor, "관리자 노트북", DAY(1), DAY(2), DAY(10)).run();
    await h.db.prepare("INSERT INTO device_check_signals (id, user_id, login_id, source, action, checked_at, vpn, proxy) VALUES (?, ?, ?, 'fingerprint', 'login.passkey', ?, 0, 1)")
      .bind("audit-check", adminId, "visit", DAY(2)).run();
    await h.db.prepare("INSERT INTO login_ip_snapshots (login_id, ip, snapshot, known_at, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind("visit", ip, '{"provider":"Historical provider"}', DAY(2), DAY(2)).run();
    const row: AuditRow = { id: "detailed-row", actor_user_id: adminId, target_user_id: userId, occurred_at: DAY(3), event_type: "test.event", outcome: "success", request_path: "/test", client_ip: ip,
      event_context: JSON.stringify({ origin: { kind: "admin" }, device: "Mac OS X Safari", auditLink: { sessionHash: hash, browserDigest: browser } }) };
    const [detail] = await enrichAuditPage(h.env, [row], true);
    expect(detail).toMatchObject({
      knownDevice: { name: "관리자 노트북", kind: "trusted" }, login: { id: "visit", method: "passkey" }, signals: { vpn: false, proxy: true },
      history: { address: { count: 2, firstSeenAt: DAY(1), lastSeenAt: DAY(2) }, device: { count: 2, firstSeenAt: DAY(1), lastSeenAt: DAY(2) } },
      addressSnapshot: { knownAt: DAY(2), data: { provider: "Historical provider" } },
    });
    expect(detail).not.toHaveProperty("signals.incognito");
    const [unrelated] = await enrichAuditPage(h.env, [{ ...row, id: "unrelated", actor_user_id: userId, target_user_id: adminId }], true);
    expect(unrelated).toMatchObject({ knownDevice: null, login: null, signals: null, history: { device: { count: 0 }, address: { count: 1 } } });

    let readCalls = 0;
    const counted = { ...h.env, DB: { ...h.db, prepare: (sql: string) => { readCalls++; return h.db.prepare(sql); } } as D1Database };
    await enrichAuditPage(counted, [row]);
    const one = readCalls;
    readCalls = 0;
    await enrichAuditPage(counted, Array.from({ length: 100 }, (_, index) => ({ ...row, id: `new-row-${index}` })));
    expect(readCalls).toBe(one);
    expect(readCalls).toBe(2);
  });

  test("network filters match CIDRs before paging and old rows keep their original hash", async () => {
    await h.db.prepare("INSERT INTO location_places (id,name,latitude,longitude,radius_m,allowed_cidrs,created_by,created_at,updated_at) VALUES ('audit-office','본사',0,0,100,?,?,?,?)")
      .bind('["203.0.113.0/27","2001:db8:12::/48"]', adminId, DAY(1), DAY(1)).run();
    for (const [id, ip] of [["old-v4", "203.0.113.7"], ["old-v6", "2001:db8:12::5"], ["old-mapped", "::ffff:203.0.113.7"], ["old-outside", "2001:db8:122::1"]] as const) {
      const old = { id, occurred_at: DAY(3), actor_user_id: null, target_user_id: null, event_type: "test.old", outcome: "success" as const, request_path: "/old", client_ip: ip };
      const hash = await auditContentHash(old, 1);
      await h.db.prepare(`INSERT INTO audit_events (id, occurred_at, event_type, outcome, request_path, client_ip, content_hash, hash_version, log_pos)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, (SELECT MAX(log_pos)+1 FROM audit_events))`).bind(id, old.occurred_at, old.event_type, old.outcome, old.request_path, ip, hash).run();
    }
    const search = async (value: string) => {
      const response = await h.admin.call(`/api/admin/audit-events?page=1&limit=2&query=${encodeURIComponent(`type = "test.old" and network = "${value}"`)}`);
      expect(response.status).toBe(200);
      return response.json() as Promise<{ total: number; events: Array<{ id: string; origin: unknown; client: unknown; knownDevice: unknown; network: { company: boolean } }> }>;
    };
    const inside = await search("company"), outside = await search("outside");
    expect(inside.total).toBe(3);
    expect(inside.events.every((event) => event.network.company)).toBe(true);
    expect(outside.total).toBe(1);
    expect(outside.events[0]).toMatchObject({ id: "old-outside", origin: null, client: null, knownDevice: null, network: { company: null } });
    expect((await verifyAuditEventChain(h.env)).verified).toBe(true);
  });

  test("a deleted app is still identified by the name recorded in event details", async () => {
    const events = await resolveAuditResources(h.env, [{ id: "old-app", event_type: "app.access_granted",
      target_user_id: adminId, request_path: "/api/oauth2/token", event_context: '{"details":{"appName":"계산대 (테스트)"}}' }]);
    expect(events.get("old-app")).toMatchObject({ kind: "app", name: "계산대 (테스트)" });
  });
});

test("client metadata keeps real versions, leaves UA-reduced versions unknown and bounds the text", () => {
  expect(auditClientOf(new Headers({ "user-agent": "Mozilla/5.0 (iPad; CPU OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1" })))
    .toMatchObject({ os: "iPadOS", osVersion: "17.3", kind: "tablet", browser: "Safari", browserVersion: "17.3", inApp: false });
  expect(auditClientOf(new Headers({ "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 " + "x".repeat(350) })))
    .toMatchObject({ os: "macOS", osVersion: null, browserVersion: "131", userAgent: expect.stringMatching(/^.{300}$/) });
});
