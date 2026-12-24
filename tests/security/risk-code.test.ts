import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { stepUpOutcome } from "../../src/auth/opaque-login";
import { getSessionMfaProof, recordSessionFirstFactor } from "../../src/mfa/second-factor";
import { administratorMfaAllowed } from "../../src/security/authorization";
import { getStepUpChallenge, openStepUpChallenge, riskSecondFactors, usableSecondFactors } from "../../src/security/step-up";
import { harness } from "./hardening-harness";

/** A risky sign-in of an account without a second factor is answered with a code, and only that is. */
describe("a code answers a risky sign-in", () => {
  const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", MFA_SMS_WEBHOOK_URL: "https://otp.test/sms" });
  const EMAIL = "riskadmin@harden.test";
  const RISK = ["impossible_travel"];
  const send = "/api/auth/two-factor/send-otp";
  const verify = "/api/auth/two-factor/verify-otp";
  const toMail = { method: "POST", body: { channel: "email", confirm: EMAIL } };
  const realFetch = globalThis.fetch;
  let sent: Array<{ url: string; otp: string }> = [];
  let userId = "";
  const token = () => h.admin.token();
  const open = (reasons = RISK) => openStepUpChallenge({ env: h.env, sessionToken: token(), userId, reasons, requestPath: "/x" });
  const state = async () => (await getStepUpChallenge(h.env, token())).state;
  const typed = (code: string) => h.admin.call(verify, { method: "POST", body: { code } });
  const another = (code: string) => (code === "000000" ? "000001" : "000000");

  beforeAll(async () => {
    userId = await h.setup("riskadmin");
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { otp?: string; code?: string };
      sent.push({ url: String(input), otp: String(body.otp ?? body.code) });
      return new Response(null, { status: 204 });
    }) as typeof fetch;
  });
  afterAll(() => { globalThis.fetch = realFetch; });
  beforeEach(async () => {
    sent = [];
    for (const table of ["session_step_up_requirements", "session_mfa_proofs", "session_first_factors", "mfa_enroll_gates", "fingerprint_lookup_limits", "code_verification_attempts"]) await h.db.prepare(`DELETE FROM ${table}`).run();
    await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 0, "phoneNumber" = NULL, "phoneNumberVerified" = 0 WHERE id = ?').bind(userId).run();
  });

  test("it is asked for where the sign-in was refused before, and nowhere else", async () => {
    expect(await usableSecondFactors(h.env, userId)).toEqual([]);
    expect(await riskSecondFactors(h.env, userId)).toEqual(["otp"]);
    expect(await stepUpOutcome(h.env, userId, RISK)).toMatchObject({ allowed: true, action: "step_up" });
    // A new device alone still asks nothing, and a sign-in by code gets no second code.
    expect(await stepUpOutcome(h.env, userId, ["untrusted_device"])).toMatchObject({ allowed: true, action: "allow" });
    expect(await stepUpOutcome(h.env, userId, RISK, "email")).toMatchObject({ allowed: false, action: "deny" });
    // Nothing to send it with, or codes switched off: refused as before.
    for (const off of [{ MFA_OTP_EMAIL_WEBHOOK_URL: undefined }, { MFA_ALLOW_OTP: "off" }]) {
      expect(await stepUpOutcome({ ...h.env, ...off } as typeof h.env, userId, RISK)).toMatchObject({ allowed: false, action: "deny" });
    }
  });

  test("the right code lifts the challenge without enrolling or proving a second factor", async () => {
    await open();
    const screen = await (await h.admin.call("/api/security/step-up/challenge")).json() as { required: boolean; ui: { methods: Array<{ key: string }> } };
    expect(screen.required).toBeTrue();
    expect(screen.ui.methods.map((method) => method.key)).toEqual(["email"]);

    expect((await h.admin.call(send, { method: "POST", body: { channel: "email", confirm: "else@harden.test" } })).status).toBe(400);
    expect(sent).toHaveLength(0);
    expect((await h.admin.call(send, toMail)).status).toBe(200);
    expect(sent.map((message) => message.url)).toEqual(["https://otp.test/mail"]);
    expect((await typed(another(sent[0]!.otp))).status).toBe(400);
    expect(await state()).toBe("pending");
    expect((await typed(sent[0]!.otp)).status).toBe(200);
    expect(await state()).toBe("satisfied");

    expect(await getSessionMfaProof(h.env, token())).toBeNull();
    expect(await h.db.prepare('SELECT "twoFactorEnabled" AS on_ FROM "user" WHERE id = ?').bind(userId).first<number>("on_")).toBe(0);
    expect(await usableSecondFactors(h.env, userId)).toEqual([]);
    // Where a second factor is required, this was none.
    const session = { user: { id: userId, role: "admin" }, session: { token: token() } };
    expect(await administratorMfaAllowed({ ...h.env, MFA_REQUIRE: "everyone" } as typeof h.env, session)).toBeFalse();
    // Used up.
    expect((await typed(sent[0]!.otp)).ok).toBeFalse();
  });

  test("the fifth error ends only the challenged login, and another session cannot resend", async () => {
    const other = h.browser();
    expect((await other.signIn("riskadmin")).ok).toBeTrue();
    const acting = other.token();
    await openStepUpChallenge({ env: h.env, sessionToken: acting, userId, reasons: RISK, requestPath: "/x" });
    await other.call(send, toMail);
    const { otp } = sent[0]!;
    const attempt = (code: string) => other.call(verify, { method: "POST", body: { code } });
    for (let i = 0; i < 4; i++) expect((await attempt(another(otp))).status).toBe(400);
    const ended = await attempt(another(otp));
    expect(ended.status).toBe(429);
    expect(await ended.json()).toMatchObject({ code: "challenge_terminated", retryAfterSeconds: 900 });
    expect(await (await other.call("/api/auth/get-session")).json()).toBeNull();
    expect((await attempt(otp)).status).toBe(401);
    expect(await h.db.prepare("SELECT 1 FROM mfa_enroll_gates WHERE session_token = ?").bind(acting).first()).toBeNull();
    expect(await (await h.admin.call("/api/auth/get-session")).json()).toMatchObject({ user: { id: userId } });
    await open();
    expect((await h.admin.call(send, toMail)).status).toBe(429);
    expect(sent).toHaveLength(1);
    expect(await state()).toBe("pending");
  });

  test("a verified phone is offered too, and a code for one session is none for another", async () => {
    await h.db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1 WHERE id = ?').bind("01012345678", userId).run();
    await open();
    expect((await h.admin.call(send, { method: "POST", body: { channel: "sms", confirm: "5678" } })).status).toBe(200);
    expect(sent.map((message) => message.url)).toEqual(["https://otp.test/sms"]);
    await h.db.prepare("UPDATE mfa_enroll_gates SET session_token = 'other' WHERE session_token = ?").bind(token()).run();
    expect((await typed(sent[0]!.otp)).status).toBe(400);
    expect(await state()).toBe("pending");
  });

  test("a session a code opened, a lapsed challenge and a required factor are not answered this way", async () => {
    await open();
    await recordSessionFirstFactor(h.env, token(), userId, "email");
    expect((await h.admin.call(send, toMail)).status).toBe(403);
    await h.db.prepare("DELETE FROM session_first_factors").run();

    await h.db.prepare("UPDATE session_step_up_requirements SET challenge_expires_at = '2000-01-01T00:00:00.000Z'").run();
    expect(await (await h.admin.call(send, toMail)).json()).toMatchObject({ code: "challenge_expired" });

    await open(["mfa_required"]);
    expect((await typed("123456")).status).toBe(403);
    expect(sent).toHaveLength(0);
    expect(await state()).toBe("pending");
  });
});
