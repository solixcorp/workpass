import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { insertAuditEvent, verifyAuditEventChain } from "../../src/audit/store";
import { createTestD1 } from "../test-d1";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { base32Decode, hotpCode } from "../../src/mfa/hotp";
import { alertRiskyLogin } from "../../src/security/risky-login-alert";
import { beginCodeCheck, mfaBucket } from "../../src/security/code-attempts";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "SelfSvc-7d9Kpw9zL2xQ";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36";

describe("my activity event details", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let userId = "";
  let otherId = "";

  async function call(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string>; cf?: Record<string, unknown>; anonymous?: boolean } = {}) {
    const headers: Record<string, string> = { ...init.headers };
    if (jar.size && !init.anonymous) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init.method && init.method !== "GET") headers.Origin = ORIGIN;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
    if (init.cf) Object.defineProperty(request, "cf", { value: init.cf });
    const response = await mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    if (!init.anonymous) for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (i > 0) { if (pair.slice(i + 1)) jar.set(pair.slice(0, i), pair.slice(i + 1)); else jar.delete(pair.slice(0, i)); }
    }
    return response;
  }
  const json = async (response: Response) => await response.json() as any;
  const events = async () => (await json(await call("/api/me/activity"))).events as any[];
  const insert = async (id: string, actor: string | null, type: string, context?: Record<string, unknown>, target = userId) => insertAuditEvent(env, {
    id, actor_user_id: actor, target_user_id: target, event_type: type, outcome: "success", request_path: "/test",
    client_ip: "203.0.113.42", event_context: context,
  });

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    userId = (await json(await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` }, body: { email: "activity@test.example", name: "Self", username: "activityuser", password: PASSWORD } }))).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "activityuser", password: PASSWORD } })).status).toBe(200);
    otherId = (await json(await call("/api/admin/users", { method: "POST", body: { email: "other@test.example", name: "Other Admin", sendEmail: false } }))).user.id;
  });

  test("captures self request IP, geo and short device in the hashed event", async () => {
    const newPassword = "A-New-Password-8kR1jKz";
    const change = (currentPassword: string, nextPassword: string) => call("/api/auth/change-password", { method: "POST", body: { currentPassword, newPassword: nextPassword }, headers: { "cf-connecting-ip": "198.51.100.5", "user-agent": UA }, cf: { city: "Seoul", region: "Seoul", country: "KR", asn: 123 } });
    expect((await change("wrong", newPassword)).ok).toBe(false);
    expect((await events()).some((e) => e.type === "identity.user.password_change.success_or_failure")).toBe(false);
    expect((await change(PASSWORD, newPassword)).ok).toBe(true);
    const event = (await events()).find((e) => e.type === "identity.user.password_change.success_or_failure");
    expect(event).toMatchObject({ category: "password_changed", appName: null, clientId: null, actor: "self", actorName: null, byAdministrator: false, ip: "198.51.100.5", place: "Seoul, Seoul, KR", device: "Mac · Chrome 120", detail: null });
    // Administrators read the full browser string in the audit log; the person's own list has only its short name.
    expect(JSON.stringify(event)).not.toContain(UA);
    expect((await verifyAuditEventChain(env)).verified).toBe(true);
  });

  test("hides an administrator's network and device from the target", async () => {
    await insert("admin-action", otherId, "mfa.hotp.admin_remove", { geo: { city: "Paris", country: "FR" }, device: "Windows Chrome" });
    expect((await events()).find((e) => e.id === "admin-action")).toMatchObject({ category: "sign_in_step_removed", actor: "administrator", actorName: null, byAdministrator: true, ip: null, place: null, device: null });
    expect(await json(await call("/api/me/activity/admin-action"))).toEqual({ method: null, network: null, risk: null });
    expect((await call("/api/me/activity/admin-action/confirm", { method: "POST" })).status).toBe(404);
    await insert("impersonated", userId, "identity.user.password_set", { impersonatedBy: otherId, geo: { city: "Paris" }, device: "Windows Chrome" });
    expect((await events()).find((e) => e.id === "impersonated")).toMatchObject({ actor: "administrator", ip: null, place: null, device: null });
  });

  test("old and system events handle missing context", async () => {
    await insert("old-event", null, "mfa.admin_reset");
    expect((await events()).find((e) => e.id === "old-event")).toMatchObject({ actor: "system", actorName: null, place: null, device: null, detail: null });
  });

  test("exposes only recognized details on eligible events", async () => {
    const cases: [string, string, Record<string, unknown>, string | null][] = [
      ["totp", "mfa.totp.verify", { method: "totp", factorChanged: true }, "totp"],
      ["email", "mfa.otp.verify", { method: "email", factorChanged: true }, "email"],
      ["otp", "mfa.otp.enroll_verified", { method: "otp" }, "otp"],
      ["hotp-enroll", "mfa.hotp.enroll_verified", { method: "hotp", tokenLabel: "  Desk key  " }, "hotp · Desk key"],
      ["hotp-remove", "mfa.hotp.remove", { method: "hotp", tokenLabel: "x".repeat(80) }, `hotp · ${"x".repeat(64)}`],
      ["secret", "mfa.otp.enroll_verified", { method: "NEVER-LEAK", secret: "NEVER-LEAK" }, null],
    ];
    for (const [id, type, context] of cases) await insert(`detail-${id}`, userId, type, context);
    const list = await events();
    for (const [id, , , detail] of cases) expect(list.find((event) => event.id === `detail-${id}`)?.detail).toBe(detail);
    expect(JSON.stringify(list)).not.toContain("NEVER-LEAK");
    expect((await verifyAuditEventChain(env)).verified).toBe(true);
  });

  test("HOTP is listed after verification, and after removal of the verified token", async () => {
    await grantEnrollGate(db);
    const enrolled = await call("/api/mfa/hotp/enroll", { method: "POST", body: { label: "  Desk key  " } });
    expect(enrolled.status).toBe(201);
    const token = await json(enrolled);
    expect((await events()).some((event) => event.type === "mfa.hotp.enroll")).toBe(false);
    const verify = await call("/api/mfa/hotp/verify", { method: "POST", body: { tokenId: token.tokenId, code: await hotpCode(base32Decode(token.secretBase32), 0) } });
    expect(verify.status).toBe(200);
    const removed = await call(`/api/mfa/hotp/${token.tokenId}`, { method: "DELETE" });
    expect(removed.status).toBe(200);
    const list = await events();
    expect(list.find((event) => event.type === "mfa.hotp.enroll_verified" && event.id !== "detail-hotp-enroll")).toMatchObject({ category: "sign_in_step_added", detail: "hotp · Desk key" });
    expect(list.find((event) => event.type === "mfa.hotp.remove" && event.id !== "detail-hotp-remove")?.detail).toBe("hotp · Desk key");
    expect((await verifyAuditEventChain(env)).verified).toBe(true);
  });

  test("only relevant incidents appear, and another person's change stays private", async () => {
    for (const type of ["authentication.username.success_or_failure", "mfa.totp.verify", "mfa.otp.enroll_start", "mfa.hotp.enroll", "identity.user.sessions_revoke.success_or_failure"]) {
      await insert(type, userId, type, { via: "sign_out_link" });
    }
    await insert("another-account", userId, "identity.user.password_reset.success_or_failure", undefined, otherId);
    const request = new Request(`${ORIGIN}/api/opaque/auth/finish`, { headers: { "cf-connecting-ip": "198.51.100.33", "user-agent": UA } });
    await alertRiskyLogin(env, { userId, from: request, reasons: ["bot_detected"], outcome: "blocked", proof: "password" });
    await alertRiskyLogin(env, { userId, from: request, reasons: ["bot_detected"], outcome: "blocked", proof: "passkey" });
    await alertRiskyLogin(env, { userId, from: request, reasons: ["device_unchecked"], outcome: "signed_in", proof: "password" });
    for (let n = 0; n < 5; n++) {
      const check = await beginCodeCheck(env, mfaBucket(userId));
      if (!(check instanceof Response)) await check.wrong();
    }
    await insert("drift", userId, "authentication.session.location_violation");
    const list = await events();
    expect(list.filter((event) => event.category === "suspicious_sign_in")).toHaveLength(1);
    expect(list.filter((event) => event.category === "suspicious_activity").map((event) => event.type).sort()).toEqual([
      "authentication.code_locked", "authentication.risky_login_succeeded", "authentication.session.location_violation",
    ]);
    expect(list.some((event) => event.id === event.type || event.id === "another-account")).toBe(false);
    expect((await json(await call("/api/me/activity"))).logins).not.toHaveLength(0);
    expect((await call("/api/me/activity/another-account")).status).toBe(404);
    expect((await call("/api/me/suspicious-reports", { method: "POST", body: { eventId: "another-account" } })).status).toBe(404);
  });

  test("a read that fails is an error, not an account where nothing happened", async () => {
    await env.DB.prepare("ALTER TABLE suspicious_reports RENAME TO suspicious_reports_away").run();
    try {
      expect((await call("/api/me/activity")).status).toBe(503);
    } finally {
      await env.DB.prepare("ALTER TABLE suspicious_reports_away RENAME TO suspicious_reports").run();
    }
    expect((await call("/api/me/activity")).status).toBe(200);
  });

  test("requires a session", async () => {
    expect((await call("/api/me/activity", { anonymous: true })).status).toBe(401);
  });
});
