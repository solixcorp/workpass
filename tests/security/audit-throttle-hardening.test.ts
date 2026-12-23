import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { base32Decode, harness, hotp } from "./hardening-harness";

/** Guessing and push budgets on the platform's own factors. */
describe("hardware token and Duo budgets", () => {
  const h = harness();
  let userId = "";

  beforeAll(async () => { userId = await h.setup("tokenadmin"); });

  test("five wrong hardware-token codes lock the method for a while and tell the person", async () => {
    await grantEnrollGate(h.db);
    const enroll = await (await h.admin.call("/api/mfa/hotp/enroll", { method: "POST", body: { label: "키" } })).json() as { tokenId: string; secretBase32: string };
    const secret = base32Decode(enroll.secretBase32);
    expect((await h.admin.call("/api/mfa/hotp/verify", { method: "POST", body: { tokenId: enroll.tokenId, code: await hotp(secret, 0) } })).status).toBe(200);
    const right = await hotp(secret, 1);
    const wrong = right === "000000" ? "000001" : "000000";
    for (let i = 0; i < 5; i += 1) expect((await h.admin.call("/api/mfa/hotp/verify", { method: "POST", body: { code: wrong } })).status).toBe(400);
    const locked = await h.admin.call("/api/mfa/hotp/verify", { method: "POST", body: { code: right } });
    expect(locked.status).toBe(429);
    expect(locked.headers.get("Retry-After")).not.toBeNull();
    expect((await h.admin.call("/api/mfa/hotp/verify", { method: "POST", body: { code: right } })).status).toBe(429);
    const told = await h.db.prepare("SELECT title FROM user_notifications WHERE user_id = ? AND title = ?")
      .bind(userId, "보안 토큰 코드가 여러 번 틀렸어요").all();
    expect(told.results).toHaveLength(1);
    // Once the window passes, the right code works and clears the count.
    await h.db.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'hotp_verify:%'").run();
    expect((await h.admin.call("/api/mfa/hotp/verify", { method: "POST", body: { code: right } })).status).toBe(200);
    expect(await h.db.prepare("SELECT 1 FROM fingerprint_lookup_limits WHERE budget_key = ?").bind(`hotp_verify:${userId}`).first()).toBeNull();
  });
});

describe("Duo push budget", () => {
  const h = harness({ DUO_IKEY: "DIK", DUO_SKEY: "duo-secret", DUO_API_HOSTNAME: "api.duo.test" });
  const realFetch = globalThis.fetch;
  let pushes = 0;

  beforeAll(async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (!String(input).startsWith("https://api.duo.test/")) return realFetch(input, init);
      pushes += 1;
      return Response.json({ stat: "OK", response: { result: "deny", status: "deny", status_message: "Denied" } });
    }) as typeof fetch;
    await h.setup("duoadmin");
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("a session cannot keep ringing the person's phone", async () => {
    for (let i = 0; i < 5; i += 1) expect((await h.admin.call("/api/mfa/duo/verify", { method: "POST", body: {} })).status).toBe(200);
    expect((await h.admin.call("/api/mfa/duo/verify", { method: "POST", body: {} })).status).toBe(429);
    expect(pushes).toBe(5);
  });
});

describe("audit of impersonation and of refused registrations", () => {
  const h = harness();
  let adminId = "";
  let targetId = "";

  beforeAll(async () => {
    adminId = await h.setup("auditadmin");
    const created = await h.admin.call("/api/admin/users", { method: "POST", body: { email: "target@harden.test", name: "Target", sendEmail: false } });
    targetId = ((await created.json()) as { user: { id: string } }).user.id;
  });

  const events = (type: string) => h.db.prepare(
    "SELECT actor_user_id AS actor, target_user_id AS target, outcome, event_context AS context FROM audit_events WHERE event_type = ? ORDER BY occurred_at",
  ).bind(type).all<{ actor: string | null; target: string | null; outcome: string; context: string | null }>().then((r) => r.results);

  test("impersonating a user needs the exact origin, is audited, tells the user and names the administrator", async () => {
    expect((await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: targetId }, origin: null })).status).toBe(403);
    expect((await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: targetId }, origin: "https://evil.test" })).status).toBe(403);
    expect((await events("identity.user.impersonate.success_or_failure"))).toEqual([]);

    const started = await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: targetId } });
    expect(started.status).toBe(200);
    expect(await events("identity.user.impersonate.success_or_failure")).toEqual([
      expect.objectContaining({ actor: adminId, target: targetId, outcome: "success" }),
    ]);
    const notice = await h.db.prepare("SELECT kind, title FROM user_notifications WHERE user_id = ? AND kind = 'security_account'").bind(targetId).all();
    expect(notice.results).toEqual([{ kind: "security_account", title: "관리자가 내 계정으로 로그인했어요" }]);

    // Something the administrator does as the user carries their id.
    await h.admin.call("/api/auth/change-password", { method: "POST", body: { currentPassword: "not-it-0123456789", newPassword: "Another-7d9Kpw9zL2xQ" } });
    const changes = await events("identity.user.password_change.success_or_failure");
    expect(changes.length).toBeGreaterThan(0);
    expect(JSON.parse(changes.at(-1)!.context ?? "{}")).toMatchObject({ impersonatedBy: adminId });
    // So does an event written outside the Better Auth middleware.
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Changed By Proxy" } })).status).toBe(200);
    const edits = await events("identity.user.self_profile_update");
    expect(edits.length).toBeGreaterThan(0);
    expect(JSON.parse(edits.at(-1)!.context ?? "{}")).toMatchObject({ impersonatedBy: adminId });

    expect((await h.admin.call("/api/auth/admin/stop-impersonating", { method: "POST", body: {} })).status).toBe(200);
    expect(await events("identity.user.impersonate_stop.success_or_failure")).toEqual([
      expect.objectContaining({ actor: adminId, target: targetId, outcome: "success" }),
    ]);
    const me = await (await h.admin.call("/api/auth/get-session")).json() as { user: { id: string } };
    expect(me.user.id).toBe(adminId);
    // The administrator's own session is not an impersonation.
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Admin Again" } })).status).toBe(200);
    expect(JSON.parse((await events("identity.user.self_profile_update")).at(-1)!.context ?? "{}").impersonatedBy).toBeUndefined();
  });

  test("refused public registrations stop adding audit rows past the per-address budget", async () => {
    const attempt = (ip: string) => h.browser().call("/api/auth/sign-up/email", {
      method: "POST", headers: { "CF-Connecting-IP": ip },
      body: { email: `x${crypto.randomUUID()}@harden.test`, password: "Whatever-7d9Kpw9zL2xQ", name: "X" },
    });
    for (let i = 0; i < 20; i += 1) expect((await attempt("198.51.100.7")).status).toBe(404);
    expect((await attempt("198.51.100.7")).status).toBe(429);
    expect((await attempt("198.51.100.7")).status).toBe(429);
    expect(await events("identity.user.public_registration.denied")).toHaveLength(20);
    // Another address has its own budget.
    expect((await attempt("198.51.100.8")).status).toBe(404);
  });
});
