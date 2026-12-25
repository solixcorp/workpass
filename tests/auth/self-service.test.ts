import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

/** Notifications, the person's own page, suspicious reports and the overview. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "SelfSvc-7d9Kpw9zL2xQ";

describe("self service and overview", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let adminId = "";

  async function call(path: string, init?: { method?: string; body?: unknown; headers?: Record<string, string> }) {
    const headers: Record<string, string> = { ...(init?.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init?.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
    if (init?.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
      method: init?.method ?? "GET", headers, redirect: "manual",
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
    }), env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (i <= 0) continue;
      const value = pair.slice(i + 1);
      if (value === "") jar.delete(pair.slice(0, i)); else jar.set(pair.slice(0, i), value);
    }
    return response;
  }
  const json = async (response: Response) => (await response.json()) as any;

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    adminId = (await json(await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@self.test", name: "Admin", username: "selfadmin", password: PASSWORD },
    }))).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "selfadmin", password: PASSWORD } })).status).toBe(200);
  });

  test("people who gain an app are told, and read their notifications", async () => {
    const created = await json(await call("/api/admin/users", { method: "POST", body: { email: "ana@self.test", name: "Ana", sendEmail: false } }));
    const anaId = created.user.id as string;
    const group = (await json(await call("/api/admin/directory-groups", { method: "POST", body: { name: "design", description: "" } }))).group;
    await call(`/api/admin/directory-groups/${group.id}/members`, { method: "POST", body: { userId: anaId } });
    await call("/api/admin/applications", { method: "POST", body: { slug: "figma", name: "Figma", protocol: "bookmark", launchUrl: "https://figma.example.com" } });
    // A switched-off app tells nobody; switching it on tells the people it is for.
    await call("/api/admin/applications/figma/assignment", { method: "PUT", body: { mode: "groups", groups: [group.id] } });
    expect((await db.prepare("SELECT COUNT(*) AS n FROM user_notifications").first<{ n: number }>())!.n).toBe(0);
    expect((await call("/api/admin/applications/figma/enable", { method: "POST", body: {} })).status).toBe(200);
    const told = await db.prepare("SELECT title, body FROM user_notifications WHERE user_id = ?").bind(anaId).all<{ title: string; body: string }>();
    expect(told.results).toEqual([{ title: "새 앱을 사용할 수 있습니다", body: "Figma을(를) 이제 열 수 있습니다." }]);
    // Someone outside the group is not told.
    const others = await db.prepare("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id != ?").bind(anaId).first<{ n: number }>();
    expect(others!.n).toBe(0);

    await db.prepare("INSERT INTO user_notifications (id, user_id, kind, title, body, created_at) VALUES ('n1', ?, 'x', 'Hello', 'Body', ?)").bind(adminId, new Date().toISOString()).run();
    const list = await json(await call("/api/me/notifications"));
    expect(list).toMatchObject({ unread: 1, notifications: [{ id: "n1", title: "Hello", readAt: null }] });
    await call("/api/me/notifications/read", { method: "POST", body: {} });
    expect((await json(await call("/api/me/notifications"))).unread).toBe(0);
  });

  test("a person can edit their name and needs SMS verification for a new number", async () => {
    expect((await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "010" } })).status).toBe(400);
    expect((await call("/api/me/profile", { method: "PUT", body: { name: "Admin Self" } })).status).toBe(200);
    const phone = await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01099998888" } });
    expect(phone.status).toBe(409);
    expect(await json(phone)).toMatchObject({ reason: "unavailable" });
    expect(await json(await call("/api/me/profile"))).toMatchObject({ name: "Admin Self", phoneNumber: null, phoneVerified: false });
    // A cross-origin write is refused.
    const refused = await call("/api/me/profile", { method: "PUT", body: { name: "x" }, headers: { Origin: "https://evil.example" } });
    expect(refused.status).toBe(403);
  });

  test("recent activity groups sign-ins by device and a report reaches the administrators once", async () => {
    const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36";
    for (const id of ["a", "b"]) {
      await db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, country, city, method) VALUES (?, ?, ?, '198.51.100.7', ?, 'KR', 'Seoul', 'password')")
        .bind(id, adminId, new Date().toISOString(), ua).run();
    }
    const activity = await json(await call("/api/me/activity"));
    expect(activity.logins[0]).toMatchObject({ device: "Windows PC · Chrome 120", location: "Seoul, KR", count: 2, reported: false });

    const loginId = activity.logins[0].loginId as string;
    expect((await call("/api/me/suspicious-reports", { method: "POST", body: { loginId: "nope" } })).status).toBe(404);
    expect((await call(`/api/me/activity/${loginId}/confirm`, { method: "POST" })).status).toBe(200);
    const made = await call("/api/me/suspicious-reports", { method: "POST", body: { loginId, summary: "내가 아님" } });
    expect(made.status).toBe(201);
    const receipt = await json(made);
    expect(receipt).toMatchObject({ id: expect.any(String), reportedAt: expect.stringMatching(/^\d{4}-/) });
    expect((await call("/api/me/suspicious-reports", { method: "POST", body: { loginId } })).status).toBe(409);
    const told = await db.prepare("SELECT title FROM user_notifications WHERE kind = 'suspicious_report'").all<{ title: string }>();
    expect(told.results.length).toBe(1);

    // The report is recorded as their "no", with its time, and replaces what they said before.
    const after = (await json(await call("/api/me/activity"))).logins[0];
    expect(after).toMatchObject({ reported: true, reportedAt: receipt.reportedAt });
    expect((await json(await call("/api/me/security-state"))).confirmedActivity).not.toContain(loginId);
    expect((await call(`/api/me/activity/${loginId}/confirm`, { method: "POST" })).status).toBe(409);
    expect((await json(await call("/api/me/security-state"))).confirmedActivity).not.toContain(loginId);
    const logged = await db.prepare("SELECT event_context AS context FROM audit_events WHERE event_type = 'security.suspicious_report' AND outcome = 'success' ORDER BY rowid DESC LIMIT 1").first<{ context: string }>();
    expect(JSON.parse(logged!.context)).toMatchObject({ answer: "not_me", activityId: loginId });

    const reports = await json(await call("/api/admin/suspicious-reports"));
    expect(reports.reports).toHaveLength(1);
    expect(reports.reports[0]).toMatchObject({ email: "admin@self.test", status: "open" });
    // One report leads to the exact record: the sign-in's own event when the log has it, else the sign-in itself.
    const view = `/api/admin/suspicious-reports/${reports.reports[0].id}`;
    const alone = await json(await call(view));
    expect(alone).toMatchObject({ report: { email: "admin@self.test", summary: expect.stringContaining("내가 아님") }, eventId: null, signIn: { ip: "198.51.100.7", device: "Windows PC · Chrome 120", location: "Seoul, KR" } });
    const logSignIn = (id: string, ip: string, seconds: number) => db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, event_type, outcome, request_path, client_ip) VALUES (?, ?, ?, 'authentication.workpass.login', 'success', '/x', ?)")
      .bind(id, new Date(Date.parse(alone.at) + seconds * 1000).toISOString(), adminId, ip).run();
    await logSignIn("other-address", "198.51.100.8", 1);
    await logSignIn("much-later", "198.51.100.7", 40);
    await logSignIn("the-sign-in", "198.51.100.7", 2);
    expect((await json(await call(view))).eventId).toBe("the-sign-in");
    expect((await call("/api/admin/suspicious-reports/none")).status).toBe(404);
    expect((await call(`/api/admin/suspicious-reports/${reports.reports[0].id}/close`, { method: "POST", body: {} })).status).toBe(200);
    expect((await json(await call("/api/admin/suspicious-reports"))).reports).toHaveLength(0);

    // Something other than a sign-in is reported by its own id, and only if it is about this person.
    const event = (id: string, actor: string, target: string) => db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path) VALUES (?, ?, ?, ?, 'mfa.totp.enroll', 'success', '/x')")
      .bind(id, new Date().toISOString(), actor, target).run();
    await event("mine", adminId, adminId);
    await event("foreign", "x", "y");
    const eventDetails = async () => (await json(await call("/api/me/activity"))).events.find((entry: { id: string }) => entry.id === "mine");
    expect(await eventDetails()).toMatchObject({ reported: false, reportedAt: null });
    expect((await call("/api/me/suspicious-reports", { method: "POST", body: { eventId: "foreign" } })).status).toBe(404);
    const submitted = await Promise.all([1, 2].map(() => call("/api/me/suspicious-reports", { method: "POST", body: { eventId: "mine" } })));
    expect(submitted.map((response) => response.status).sort()).toEqual([201, 409]);
    const eventReceipt = await json(submitted.find((response) => response.status === 201)!);
    expect(await eventDetails()).toMatchObject({ reported: true, reportedAt: eventReceipt.reportedAt });
  });

  test("a chosen period lists every sign-in and change inside it, and says where a full list stops", async () => {
    const login = (id: string, at: string, user = adminId) => db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, method) VALUES (?, ?, ?, '198.51.100.9', 'X', 'password')").bind(id, user, at).run();
    const event = (id: string, at: string) => db.prepare("INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path) VALUES (?, ?, ?, ?, 'mfa.totp.enroll', 'success', '/x')").bind(id, at, adminId, adminId).run();
    // 1 March in Seoul.
    const start = Date.now() - 45 * 86_400_000;
    const at = (hour: number, offset = 0) => new Date(start + hour * 3_600_000 + offset).toISOString();
    const period = `?from=${at(0)}&to=${at(24)}`;
    await login("before", at(0, -1));
    await login("first", at(0));
    await login("again", at(12));
    await login("after", at(24));
    await login("stranger", at(12), "someone-else");
    await event("event-before", at(0, -1));
    await event("event-first", at(0));
    await event("old-change", at(13));
    await event("event-after", at(24));
    const ids = (body: any) => [body.logins.map((entry: any) => entry.loginId), body.events.map((entry: any) => entry.id), body.completeSince];
    expect(ids(await json(await call(`/api/me/activity${period}`)))).toEqual([["again", "first"], ["old-change", "event-first"], null]);
    expect((await json(await call("/api/me/activity"))).events.map((entry: any) => entry.id)).not.toContain("old-change");

    for (let n = 0; n < 200; n += 1) await login(`many-${n}`, at(14, n * 1000));
    const full = await json(await call(`/api/me/activity${period}`));
    expect([full.logins.length, full.events.length, full.completeSince]).toEqual([200, 0, at(14)]);
    await db.prepare("DELETE FROM login_history WHERE id LIKE 'many-%'").run();

    const now = Date.now();
    const retentionRange = `?from=${new Date(now - 181 * 86_400_000).toISOString()}&to=${at(24)}`;
    const retained = await json(await call(`/api/me/activity${retentionRange}`));
    expect(Math.abs(Date.parse(retained.completeSince) - (now - 180 * 86_400_000))).toBeLessThan(1000);
    await db.prepare("ALTER TABLE login_history RENAME TO unavailable_login_history").run();
    try {
      expect((await call(`/api/me/activity${period}`)).status).toBe(503);
    } finally {
      await db.prepare("ALTER TABLE unavailable_login_history RENAME TO login_history").run();
    }

    for (const bad of ["?from=2025-03-01", "?from=2025-03-01T00:00:00Z", "?from=2025-03-02T00:00:00Z&to=2025-03-01T00:00:00Z", "?from=2025-01-01T00:00:00Z&to=2026-03-01T00:00:00Z", "?from=2025-13-01T00:00:00Z&to=2025-14-01T00:00:00Z"]) {
      expect((await call(`/api/me/activity${bad}`)).status).toBe(400);
    }
  });

  test("the default list publishes its cutoff when there are more than 50 security events", async () => {
    expect((await json(await call("/api/me/activity"))).completeSince).toBeUndefined();
    const now = Date.now();
    const at = (n: number) => new Date(now + (n + 60) * 1000).toISOString();
    for (let n = 0; n < 51; n++) {
      await db.prepare(`INSERT INTO audit_events (id, occurred_at, actor_user_id, event_type, outcome, request_path)
        VALUES (?, ?, ?, 'mfa.totp.enroll', 'success', '/test')`).bind(`recent-cap-${n}`, at(n), adminId).run();
    }
    const activity = await json(await call("/api/me/activity"));
    expect(activity.events).toHaveLength(50);
    expect(activity.events.at(-1)).toMatchObject({ id: "recent-cap-1", at: at(1) });
    expect(activity.completeSince).toBe(at(1));
    await db.prepare("DELETE FROM audit_events WHERE id LIKE 'recent-cap-%'").run();
  });

  test("recent activity prefers visitor digests and preserves legacy grouping", async () => {
    const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36";
    const records = [
      ["digest-a-old", "a1b2c3d4aaaa", "2025-01-01T00:00:00.000Z", "Seoul"],
      ["digest-a-new", "a1b2c3d4aaaa", "2025-01-02T00:00:00.000Z", "Busan"],
      ["digest-b", "b1b2c3d4bbbb", "2025-01-03T00:00:00.000Z", "Seoul"],
      ["legacy-a", null, "2025-01-04T00:00:00.000Z", "Seoul"],
      ["legacy-b", null, "2025-01-05T00:00:00.000Z", "Seoul"],
    ] as const;
    for (const [id, digest, at, city] of records) {
      await db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, country, city, method, visitor_digest) VALUES (?, ?, ?, '198.51.100.8', ?, 'KR', ?, 'password', ?)")
        .bind(id, adminId, at, ua, city, digest).run();
    }
    const logins = (await json(await call("/api/me/activity"))).logins as Array<any>;
    const deviceA = logins.find((login) => login.digestTag === "a1b2c3d4");
    const deviceB = logins.find((login) => login.digestTag === "b1b2c3d4");
    expect(deviceA).toMatchObject({ count: 2, location: "Busan, KR", digestTag: "a1b2c3d4" });
    expect(deviceB).toMatchObject({ count: 1, digestTag: "b1b2c3d4" });
    expect(logins.find((login) => login.device === "Mac · Chrome 120" && login.digestTag === null)).toMatchObject({ count: 2, location: "Seoul, KR" });
  });

  test("asking for an app needs a message and reaches the administrators", async () => {
    expect((await call("/api/me/app-requests", { method: "POST", body: { slug: "figma", message: " " } })).status).toBe(400);
    expect((await call("/api/me/app-requests", { method: "POST", body: { slug: "missing", message: "please" } })).status).toBe(404);
    expect((await call("/api/me/app-requests", { method: "POST", body: { slug: "figma", message: "디자인 작업에 필요합니다" } })).status).toBe(201);
    const told = await db.prepare("SELECT title, body FROM user_notifications WHERE kind = 'app_request'").all<{ title: string; body: string }>();
    expect(told.results[0]).toMatchObject({ title: "앱 접근 요청: Figma" });
    expect(told.results[0]!.body).toContain("디자인 작업에 필요합니다");
    // Without an app, the message still goes out.
    expect((await call("/api/me/app-requests", { method: "POST", body: { message: "회계 도구가 필요해요" } })).status).toBe(201);
  });

  test("the overview counts, lists things to do and the security signals", async () => {
    await db.prepare("INSERT INTO suspicious_reports (id, user_id, summary, created_at) VALUES ('r9', ?, 's', ?)").bind(adminId, new Date().toISOString()).run();
    const overview = await json(await call("/api/admin/overview"));
    expect(overview.counts).toMatchObject({ users: 2, groups: 1 });
    expect(overview.counts.apps).toBeGreaterThanOrEqual(1);
    expect(overview.tasks.map((t: any) => t.id)).toContain("reports");
    expect(overview.tasks.find((t: any) => t.id === "passwords")?.count).toBeGreaterThanOrEqual(1);
    expect(overview.changes.length).toBeGreaterThan(0);
    expect(overview.security.windowDays).toBe(30);
    expect(overview.services.map((s: any) => s.name)).toContain("기기 위험 판정");
  });

  test("none of it is open without a session", async () => {
    jar.clear();
    for (const path of ["/api/me/notifications", "/api/me/profile", "/api/me/activity", "/api/admin/overview", "/api/admin/suspicious-reports"]) {
      expect((await call(path)).status).toBe(401);
    }
  });
});
