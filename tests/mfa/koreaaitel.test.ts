import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { getSessionMfaProof } from "../../src/mfa/second-factor";
import { smsOtpAvailable } from "../../src/sms/verification";
import { harness, PASSWORD } from "../security/hardening-harness";

const api = "https://api.koreaaitel.com/v2/verifications";
const phone = "01012345678";
const correct = "012345";
const send = "/api/auth/two-factor/send-otp";
const verify = "/api/auth/two-factor/verify-otp";
const post = (body: object = {}) => ({ method: "POST", body });
const originalFetch = globalThis.fetch;

describe("KoreaAI Tel Verify in the WorkPass MFA routes", () => {
  let h: ReturnType<typeof harness>;
  let userId: string;
  let calls: Array<{ url: string; body: Record<string, unknown> }>;
  let creationStatus: number;
  let checkStatus: number;

  beforeEach(async () => {
    h = harness({ SMS_OTP_PROVIDER: "koreaaitel", KAT_API_KEY: "test-verify-key", MFA_SMS_WEBHOOK_URL: "https://legacy.test", MFA_OTP_EMAIL_WEBHOOK_URL: "https://email.test" });
    userId = await h.setup("katadmin");
    await h.db.prepare('UPDATE "user" SET phoneNumber = ?, phoneNumberVerified = 1 WHERE id = ?').bind(phone, userId).run();
    calls = [];
    creationStatus = 201;
    checkStatus = 200;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body));
      calls.push({ url, body });
      if (url === "https://email.test") return new Response(null, { status: 204 });
      if (url === api) {
        if (creationStatus !== 201) return Response.json({ error: "private provider error" }, { status: creationStatus, headers: { "Retry-After": "39" } });
        return Response.json({ verificationId: `VEtest${calls.length}`, channel: "sms", to: phone, status: "pending", codeLength: 6,
          expiresAt: new Date(Date.now() + body.ttlSeconds * 1000).toISOString() }, { status: 201 });
      }
      if (url.startsWith(`${api}/`) && url.endsWith("/check")) {
        if (checkStatus !== 200) return Response.json({ error: "private provider error" }, { status: checkStatus });
        const valid = body.code === correct;
        return Response.json({ verificationId: url.split("/").at(-2), valid, status: valid ? "verified" : "pending" });
      }
      throw new Error("Unexpected delivery");
    }) as typeof fetch;
  });
  afterEach(() => { globalThis.fetch = originalFetch; });

  async function enable() {
    await h.db.prepare('UPDATE "user" SET twoFactorEnabled = 1 WHERE id = ?').bind(userId).run();
  }

  test("step-up rejects a wrong code, keeps the challenge on 429 and records SMS once for the right session", async () => {
    const other = h.browser();
    expect((await other.signIn("katadmin")).ok).toBeTrue();
    await enable();
    const start = await h.admin.call(send, post({ to: "01099998888" }));
    expect(await start.json()).toEqual({ status: true });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ url: api, body: { to: phone, channel: "sms", ttlSeconds: 180 } });
    expect(calls[0]!.body).not.toHaveProperty("code");
    const saved = await h.db.prepare("SELECT value FROM verification WHERE identifier LIKE '2fa-otp-%'").first<string>("value");
    expect(saved).toMatch(/^kat\.VEtest1\..+:0$/);
    expect((await other.call(verify, post({ code: correct }))).ok).toBeFalse();
    expect(calls).toHaveLength(1);
    creationStatus = 429;
    const limited = await h.admin.call(send, post());
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Retry-After")).toBe("39");
    expect((await h.admin.call(verify, post({ code: "000000", verificationId: "VEfake" }))).ok).toBeFalse();
    expect(calls.at(-1)).toEqual({ url: `${api}/VEtest1/check`, body: { code: "000000" } });
    expect(await getSessionMfaProof(h.env, h.admin.token())).toBeNull();
    expect((await h.admin.call(verify, post({ code: correct }))).status).toBe(200);
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ userId, methods: ["sms"] });
    expect(await getSessionMfaProof(h.env, other.token())).toBeNull();
    expect((await h.admin.call(verify, post({ code: correct }))).ok).toBeFalse();
    expect(calls).toHaveLength(4);
  });

  test("a pending Better Auth login gets a session only after the remote check", async () => {
    await enable();
    const browser = h.browser();
    expect(await (await browser.signIn("katadmin")).json()).toMatchObject({ twoFactorRedirect: true });
    expect((await browser.call(send, post())).status).toBe(200);
    expect((await browser.call(verify, post({ code: "999999" }))).ok).toBeFalse();
    expect(await (await browser.call("/api/auth/get-session")).json()).toBeNull();
    expect((await browser.call(verify, post({ code: correct }))).status).toBe(200);
    expect(await getSessionMfaProof(h.env, browser.token())).toMatchObject({ userId, methods: ["sms"] });
    expect(calls.map((c) => c.url)).toEqual([api, `${api}/VEtest1/check`, `${api}/VEtest1/check`]);
  });

  test("the enrollment gate and OTP enrollment have separate single-use verifications", async () => {
    await h.passwordProof(h.admin.token(), userId);
    expect(await (await h.admin.call("/api/mfa/enrollment")).json()).toMatchObject({ labels: { otpDestination: "인증된 휴대전화" } });
    const gate = "/api/mfa/gate/code";
    const enroll = "/api/mfa/otp";
    expect((await h.admin.call(`${gate}/start`, post())).ok).toBeTrue();
    expect(calls[0]!.body.ttlSeconds).toBe(600);
    expect((await h.admin.call(`${gate}/confirm`, post({ code: "000000" }))).status).toBe(400);
    expect((await h.admin.call(`${enroll}/start`, post())).status).toBe(403);
    expect((await h.admin.call(`${gate}/confirm`, post({ code: correct }))).ok).toBeTrue();
    expect((await h.admin.call(`${gate}/confirm`, post({ code: correct }))).ok).toBeFalse();
    expect((await h.admin.call(`${enroll}/start`, post())).ok).toBeTrue();
    expect(calls[3]!.body.ttlSeconds).toBe(600);
    creationStatus = 429;
    const limited = await h.admin.call(`${enroll}/start`, post());
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Retry-After")).toBe("39");
    const typo = await h.admin.call(`${enroll}/confirm`, post({ code: correct, password: "wrong" }));
    expect(typo.status).toBe(400);
    expect(await typo.json()).toMatchObject({ reason: "password" });
    expect(calls).toHaveLength(5);
    expect((await h.admin.call(`${enroll}/confirm`, post({ code: "000000", password: PASSWORD }))).status).toBe(400);
    expect((await h.admin.call(`${enroll}/confirm`, post({ code: correct, password: PASSWORD }))).status).toBe(200);
    expect(calls.at(-1)!.url).toBe(`${api}/VEtest4/check`);
    expect(await h.db.prepare('SELECT twoFactorEnabled FROM "user" WHERE id = ?').bind(userId).first<number>("twoFactorEnabled")).toBe(1);
  });

  test("provider failures and a missing key never pass or silently select the general SMS gateway", async () => {
    await enable();
    creationStatus = 502;
    const failed = await h.admin.call(send, post());
    expect(failed.status).toBe(503);
    expect(await failed.text()).not.toContain("private provider error");
    creationStatus = 201;
    expect((await h.admin.call(send, post())).ok).toBeTrue();
    checkStatus = 503;
    expect((await h.admin.call(verify, post({ code: correct }))).status).toBe(503);
    expect(await getSessionMfaProof(h.env, h.admin.token())).toBeNull();
    delete h.env.KAT_API_KEY;
    expect(smsOtpAvailable(h.env)).toBeFalse();
    expect((await h.admin.call(send, post())).status).toBe(503);
    expect(calls.map((c) => c.url)).toEqual([api, api, `${api}/VEtest2/check`]);
  });

  test("without a verified phone, step-up waits for the email binding and verifies its code", async () => {
    await enable();
    await h.db.prepare('UPDATE "user" SET phoneNumberVerified = 0 WHERE id = ?').bind(userId).run();
    h.env.MAIL_PROVIDER = "cloudflare";
    h.env.MAIL_FROM = "noreply@example.test";
    h.env.EMAIL = { async send() { throw new Error("private provider error"); } };
    const failed = await h.admin.call(send, post());
    expect(failed.status).toBe(503);
    expect(await failed.text()).not.toContain("private provider error");
    let code = "";
    h.env.EMAIL = { async send(message) {
      expect(message.to).toBe("katadmin@harden.test");
      code = /\b\d{6}\b/.exec(message.text)?.[0] ?? "";
      return { messageId: "m1" };
    } };
    expect((await h.admin.call(send, post())).ok).toBeTrue();
    expect(code).toHaveLength(6);
    expect((await h.admin.call(verify, post({ code }))).ok).toBeTrue();
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ methods: ["email"] });
    expect(calls).toHaveLength(0);
  });

  test("changing the phone invalidates the pending SMS, while an unverified phone gets email", async () => {
    await enable();
    expect((await h.admin.call(send, post())).ok).toBeTrue();
    await h.db.prepare('UPDATE "user" SET phoneNumberVerified = 0 WHERE id = ?').bind(userId).run();
    expect((await h.admin.call(verify, post({ code: correct }))).ok).toBeFalse();
    expect(calls).toHaveLength(1);
    expect((await h.admin.call(send, post())).ok).toBeTrue();
    expect(calls.at(-1)!.url).toBe("https://email.test");
    expect((await h.admin.call(verify, post({ code: calls.at(-1)!.body.otp }))).ok).toBeTrue();
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ methods: ["email"] });
  });
});
