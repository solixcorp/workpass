import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { deliverLoginCode, KAT_REFUSAL_MS, redeemLoginCode } from "../../src/auth/login-codes";
import { getSessionMfaProof } from "../../src/mfa/second-factor";
import { smsOtpAvailable } from "../../src/sms/verification";
import { harness, PASSWORD } from "../security/hardening-harness";

const api = "https://api.koreaaitel.com/v2/verifications";
const phone = "01012345678";
const correct = "012345";
const send = "/api/auth/two-factor/send-otp";
const verify = "/api/auth/two-factor/verify-otp";
const post = (body: object = {}) => ({ method: "POST", body });
/** A signed-in person names where the code goes before one is sent. */
const toPhone = { channel: "sms", confirm: "5678" };
const toEmail = { channel: "email", confirm: "katadmin@harden.test" };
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
        if (checkStatus === 422) return Response.json({ code: "max_attempts_reached" }, { status: 422 });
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
    const start = await h.admin.call(send, post({ ...toPhone, to: "01099998888" }));
    expect(await start.json()).toEqual({ status: true });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ url: api, body: { to: phone, channel: "sms", ttlSeconds: 180 } });
    expect(calls[0]!.body).not.toHaveProperty("code");
    const saved = await h.db.prepare("SELECT value FROM verification WHERE identifier LIKE '2fa-otp-%'").first<string>("value");
    expect(saved).toMatch(/^kat\.VEtest1\..+:0$/);
    expect((await other.call(verify, post({ code: correct }))).ok).toBeFalse();
    expect(calls).toHaveLength(1);
    creationStatus = 429;
    const limited = await h.admin.call(send, post(toPhone));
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

  test("SMS and email failures across sessions end only the pending sign-in that used the fifth try", async () => {
    await enable();
    const browser = h.browser();
    expect(await (await browser.signIn("katadmin")).json()).toMatchObject({ twoFactorRedirect: true });
    expect((await browser.call(send, post())).status).toBe(200);
    for (let i = 0; i < 2; i++) expect((await browser.call(verify, post({ code: "999999" }))).status).toBe(401);
    expect((await h.admin.call(send, post(toEmail))).status).toBe(200);
    const emailCode = String(calls.at(-1)!.body.otp);
    const wrong = emailCode === "000000" ? "000001" : "000000";
    for (let i = 0; i < 2; i++) expect((await h.admin.call(verify, post({ code: wrong }))).status).toBe(401);
    const ended = await browser.call(verify, post({ code: "999999" }));
    expect(ended.status).toBe(429);
    expect(await ended.json()).toMatchObject({ code: "challenge_terminated", retryAfterSeconds: 900 });
    expect((await browser.call(verify, post({ code: correct }))).status).toBe(401);
    expect((await h.admin.call(send, post(toPhone))).status).toBe(429);
    expect((await h.admin.call(verify, post({ code: emailCode }))).status).toBe(429);
    expect(await (await h.admin.call("/api/auth/get-session")).json()).toMatchObject({ user: { id: userId } });
    expect(calls).toHaveLength(5);
    expect(await (await browser.signIn("katadmin")).json()).toMatchObject({ twoFactorRedirect: true });
    expect(await (await browser.call(send, post())).json()).toMatchObject({ code: "code_locked" });
  });

  test("Verify's max_attempts_reached on the fifth wrong SMS ends that login and blocks another send", async () => {
    await enable();
    const browser = h.browser();
    expect(await (await browser.signIn("katadmin")).json()).toMatchObject({ twoFactorRedirect: true });
    expect((await browser.call(send, post())).status).toBe(200);
    for (let i = 0; i < 4; i++) expect((await browser.call(verify, post({ code: "999999" }))).status).toBe(401);
    checkStatus = 422;
    const ended = await browser.call(verify, post({ code: "999999" }));
    expect(ended.status).toBe(429);
    expect(ended.headers.get("Retry-After")).toBe("900");
    expect(await ended.json()).toMatchObject({ code: "challenge_terminated" });
    expect((await browser.call(send, post())).status).toBe(401);
    expect(await (await h.admin.call(send, post(toPhone))).json()).toMatchObject({ code: "code_locked" });
    expect(calls).toHaveLength(6);
  });

  test("the enrollment gate and OTP enrollment have separate single-use verifications", async () => {
    await h.passwordProof(h.admin.token(), userId);
    expect(await (await h.admin.call("/api/mfa/enrollment")).json()).toMatchObject({ labels: { otpDestination: "인증된 휴대폰 번호" } });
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
    const failed = await h.admin.call(send, post(toPhone));
    expect(failed.status).toBe(503);
    expect(await failed.text()).not.toContain("private provider error");
    creationStatus = 201;
    expect((await h.admin.call(send, post(toPhone))).ok).toBeTrue();
    checkStatus = 503;
    expect((await h.admin.call(verify, post({ code: correct }))).status).toBe(503);
    expect(await h.db.prepare("SELECT 1 FROM code_verification_attempts").first()).toBeNull();
    expect(await getSessionMfaProof(h.env, h.admin.token())).toBeNull();
    delete h.env.KAT_API_KEY;
    expect(smsOtpAvailable(h.env)).toBeFalse();
    // Known beforehand, so it is said before a code is asked for.
    expect(await (await h.admin.call(send, post(toPhone))).json()).toMatchObject({ code: "delivery_unavailable" });
    expect(calls.map((c) => c.url)).toEqual([api, api, `${api}/VEtest2/check`]);
  });

  test("without a verified phone, step-up waits for the email binding and verifies its code", async () => {
    await enable();
    await h.db.prepare('UPDATE "user" SET phoneNumberVerified = 0 WHERE id = ?').bind(userId).run();
    h.env.MAIL_PROVIDER = "cloudflare";
    h.env.MAIL_FROM = "noreply@example.test";
    h.env.EMAIL = { async send() { throw new Error("private provider error"); } };
    const failed = await h.admin.call(send, post(toEmail));
    expect(failed.status).toBe(503);
    expect(await failed.text()).not.toContain("private provider error");
    let code = "";
    h.env.EMAIL = { async send(message) {
      expect(message.to).toBe("katadmin@harden.test");
      code = /\b\d{6}\b/.exec(message.text)?.[0] ?? "";
      return { messageId: "m1" };
    } };
    expect((await h.admin.call(send, post(toEmail))).ok).toBeTrue();
    expect(code).toHaveLength(6);
    expect((await h.admin.call(verify, post({ code }))).ok).toBeTrue();
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ methods: ["email"] });
    expect(calls).toHaveLength(0);
  });

  test("changing the phone invalidates the pending SMS, while an unverified phone gets email", async () => {
    await enable();
    expect((await h.admin.call(send, post(toPhone))).ok).toBeTrue();
    await h.db.prepare('UPDATE "user" SET phoneNumberVerified = 0 WHERE id = ?').bind(userId).run();
    expect((await h.admin.call(verify, post({ code: correct }))).ok).toBeFalse();
    expect(calls).toHaveLength(1);
    expect((await h.admin.call(send, post(toEmail))).ok).toBeTrue();
    expect(calls.at(-1)!.url).toBe("https://email.test");
    expect((await h.admin.call(verify, post({ code: calls.at(-1)!.body.otp }))).ok).toBeTrue();
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ methods: ["email"] });
  });

  test("a chosen email gets the code although a verified phone is on file, and only that code passes", async () => {
    await enable();
    expect((await h.admin.call(send, post(toEmail))).status).toBe(200);
    expect(calls.map((c) => c.url)).toEqual(["https://email.test"]);
    const otp = String(calls[0]!.body.otp);
    expect((await h.admin.call(verify, post({ code: otp === "000000" ? "000001" : "000000" }))).ok).toBeFalse();
    expect((await h.admin.call(verify, post({ code: otp }))).status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(await getSessionMfaProof(h.env, h.admin.token())).toMatchObject({ methods: ["email"] });
  });

  describe("signing in with a text code", () => {
    const input = { id: "login-1", identifier: "katadmin@harden.test", channel: "sms" as const };
    const redeem = (code: string, id = input.id) => redeemLoginCode(h.env, { ...input, id, code });

    test("the service makes and checks the code, which works once and for that number only", async () => {
      expect(await deliverLoginCode(h.env, { ...input, last4: "0000" })).toEqual({ userId, sent: false });
      expect(calls).toHaveLength(0);
      expect(await deliverLoginCode(h.env, { ...input, last4: "5678" })).toEqual({ userId, sent: true });
      expect(calls[0]).toMatchObject({ url: api, body: { to: phone, ttlSeconds: 180 } });
      expect(await redeem("000000")).toEqual({ ok: false, userId });
      expect(await redeem(correct)).toEqual({ ok: true, userId });
      expect((await redeem(correct)).ok).toBeFalse();
      expect(calls).toHaveLength(3);

      await deliverLoginCode(h.env, { ...input, id: "login-2", last4: "5678" });
      await h.db.prepare('UPDATE "user" SET phoneNumber = ? WHERE id = ?').bind("01087654321", userId).run();
      expect((await redeem(correct, "login-2")).ok).toBeFalse();
      expect(calls).toHaveLength(4);
    }, 20_000);

    test("a refusal takes the same time whether or not there is an account, and an outage lets nobody in", async () => {
      await deliverLoginCode(h.env, { ...input, last4: "5678" });
      checkStatus = 503;
      for (const id of [input.id, "never-sent"]) {
        const started = Date.now();
        expect((await redeem(correct, id)).ok).toBeFalse();
        expect(Date.now() - started).toBeGreaterThanOrEqual(KAT_REFUSAL_MS - 5);
      }
    }, 20_000);
  });
});
