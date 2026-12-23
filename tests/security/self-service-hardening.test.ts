import { beforeAll, describe, expect, test } from "bun:test";
import { openStepUpChallenge } from "../../src/security/step-up";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { harness, PASSWORD, totpNow } from "./hardening-harness";

/** Self-service surfaces a password-only session must not be able to turn against the account. */
describe("self-service hardening", () => {
  const h = harness();
  let userId = "";

  const challenge = () => openStepUpChallenge({ env: h.env, sessionToken: h.admin.token(), userId, reasons: ["mfa_required"], requestPath: "/" });
  const clearChallenge = () => h.db.prepare("DELETE FROM session_step_up_requirements").run();
  const device = async () => {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await h.db.prepare(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at)
      VALUES (?, ?, ?, 'Laptop', ?, ?, ?, NULL)`).bind(id, userId, `digest-${id}`, now, now, new Date(Date.now() + 86_400_000).toISOString()).run();
    return id;
  };

  beforeAll(async () => { userId = await h.setup("selfadmin"); });

  test("names refuse control characters, and messages to administrators are capped", async () => {
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Ann\tAdmin" } })).status).toBe(400);
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Ann\nAdmin" } })).status).toBe(400);
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Ann\u202eAdmin" } })).status).toBe(400);
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { name: "Ann Admin" } })).status).toBe(200);

    for (let i = 0; i < 10; i += 1) expect((await h.admin.call("/api/me/app-requests", { method: "POST", body: { message: `please ${i}` } })).status).toBe(201);
    expect((await h.admin.call("/api/me/app-requests", { method: "POST", body: { message: "again" } })).status).toBe(429);

    for (let i = 0; i < 11; i += 1) {
      await h.db.prepare("INSERT INTO login_history (id, user_id, occurred_at, ip) VALUES (?, ?, ?, '192.0.2.1')")
        .bind(`login-${i}`, userId, new Date().toISOString()).run();
    }
    for (let i = 0; i < 10; i += 1) expect((await h.admin.call("/api/me/suspicious-reports", { method: "POST", body: { loginId: `login-${i}` } })).status).toBe(201);
    expect((await h.admin.call("/api/me/suspicious-reports", { method: "POST", body: { loginId: "login-10" } })).status).toBe(429);
  });

  test("a challenged session cannot delete security notices", async () => {
    const id = crypto.randomUUID();
    await h.db.prepare("INSERT INTO user_notifications (id, user_id, kind, title, body, created_at) VALUES (?, ?, 'security_mfa', 't', 'b', ?)")
      .bind(id, userId, new Date().toISOString()).run();
    await challenge();
    const refused = await h.admin.call(`/api/me/notifications/${id}`, { method: "DELETE" });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ code: "step_up_required" });
    expect(await h.db.prepare("SELECT 1 FROM user_notifications WHERE id = ?").bind(id).first()).not.toBeNull();
    await clearChallenge();
    expect((await h.admin.call(`/api/me/notifications/${id}`, { method: "DELETE" })).status).toBe(200);
  });

  test("the session list carries ids, not tokens, and a session is ended by id", async () => {
    const other = h.browser();
    expect((await other.signIn("selfadmin")).status).toBe(200);
    const { sessions } = await (await h.admin.call("/api/security/sessions/overview")).json() as { sessions: Array<Record<string, unknown>> };
    expect(sessions.length).toBe(2);
    for (const entry of sessions) expect(entry.token).toBeUndefined();
    const body = JSON.stringify(sessions);
    expect(body).not.toContain(other.token());
    expect(body).not.toContain(h.admin.token());
    const target = sessions.find((entry) => !entry.current)!;
    expect((await h.admin.call("/api/security/sessions/nope", { method: "DELETE" })).status).toBe(404);
    expect((await h.admin.call(`/api/security/sessions/${target.id}`, { method: "DELETE", origin: null })).status).toBe(403);
    expect((await h.admin.call(`/api/security/sessions/${target.id}`, { method: "DELETE" })).status).toBe(200);
    expect(await (await other.call("/api/auth/get-session")).json()).toBeNull();
  });

  test("an administrator clearing someone's trusted devices passes the administrator gate", async () => {
    await device();
    await challenge();
    expect((await h.admin.call(`/api/security/trusted-devices/user/${userId}`, { method: "DELETE" })).status).toBe(403);
    await clearChallenge();
    expect((await h.admin.call(`/api/security/trusted-devices/user/${userId}`, { method: "DELETE", origin: "https://evil.test" })).status).toBe(403);
    expect((await h.admin.call(`/api/security/trusted-devices/user/${userId}`, { method: "DELETE" })).status).toBe(200);
  });

  test("revoking a trusted device: legacy password only while it exists, otherwise the session-bound OPAQUE proof", async () => {
    // Legacy account: still holds a server-side password.
    let id = await device();
    expect((await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: { password: "wrong-password-123" } })).status).toBe(403);
    expect((await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: { password: PASSWORD } })).status).toBe(200);

    // OPAQUE account: no server-side password, so a sent password proves nothing and is refused.
    await h.dropCredentialPasswords();
    id = await device();
    const sent = await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: { password: PASSWORD } });
    expect(sent.status).toBe(403);
    expect(await sent.json()).toMatchObject({ code: "password_confirmation_required" });
    expect((await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: {} })).status).toBe(403);
    await h.passwordProof(h.admin.token(), userId);
    await challenge();
    expect((await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: {} })).status).toBe(403);
    await clearChallenge();
    const revoked = await h.admin.call(`/api/security/trusted-devices/${id}`, { method: "DELETE", body: {} });
    expect(revoked.status).toBe(200);
    expect(await revoked.json()).toMatchObject({ revoked: 1 });
  });

  test("swapping the phone that receives codes needs reverification once a factor exists", async () => {
    // Without any factor the number is a plain profile field.
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01011112222" } })).status).toBe(200);
    await grantEnrollGate(h.db);
    const enable = await h.admin.call("/api/auth/two-factor/enable", { method: "POST", body: {} });
    expect(enable.status).toBe(200);
    const secret = new URL(((await enable.json()) as { totpURI: string }).totpURI).searchParams.get("secret")!;
    expect((await h.admin.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    await h.db.prepare("DELETE FROM mfa_enroll_gates").run();
    await h.db.prepare("DELETE FROM session_mfa_proofs").run();

    const refused = await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01099998888" } });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ code: "verification_required" });
    expect((await h.admin.call("/api/me/phone/send-code", { method: "POST", body: {} })).status).toBe(403);
    expect((await h.admin.call("/api/me/phone/verify", { method: "POST", body: { code: "123456" } })).status).toBe(403);
    // Resaving the same number, or another field, is not a change of factor.
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: "010-1111-2222", name: "Ann" } })).status).toBe(200);

    await h.passwordProof(h.admin.token(), userId);
    await recordSessionMfaProof(h.env, h.admin.token(), userId, "totp");
    await challenge();
    // An open challenge refuses it even with fresh proofs.
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01099998888" } })).status).toBe(403);
    await clearChallenge();
    expect((await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01099998888" } })).status).toBe(200);
    const row = await h.db.prepare('SELECT "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?').bind(userId).first<{ phone: string; verified: number | null }>();
    expect(row).toMatchObject({ phone: "01099998888" });
    expect(row!.verified).not.toBe(1);
    // Reverified, the code step is no longer refused for that reason (SMS is not configured here).
    expect((await h.admin.call("/api/me/phone/send-code", { method: "POST", body: {} })).status).toBe(409);
  });
});
