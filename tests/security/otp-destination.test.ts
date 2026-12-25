import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { deliverable, OTP_CHANNEL_HEADER } from "../../src/mfa/otp-destination";
import { stepUpUiFor } from "../../src/security/step-up-ui";
import { sendSms } from "../../src/sms/provider";
import { harness } from "./hardening-harness";

/** A code goes out only after the person has named where: the last four digits of the phone, or the account's email. */
describe("one-time code destination", () => {
  const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", MFA_SMS_WEBHOOK_URL: "https://otp.test/sms" });
  const EMAIL = "destadmin@harden.test";
  const realFetch = globalThis.fetch;
  let sent: Array<{ via: string; body: string }> = [];
  let userId = "";

  const send = (body: unknown, headers: Record<string, string> = {}) =>
    h.admin.call("/api/auth/two-factor/send-otp", { method: "POST", body, headers });
  const outcome = async (response: Response) => [response.status, ((await response.json()) as { code?: string }).code];

  beforeAll(async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (!url.startsWith("https://otp.test/")) return realFetch(input, init);
      sent.push({ via: url.slice(17), body: String(init?.body) });
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    userId = await h.setup("destadmin");
    await h.db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1, "twoFactorEnabled" = 1 WHERE id = ?').bind("01012345678", userId).run();
  });
  afterAll(() => { globalThis.fetch = realFetch; });
  const signIn = async () => {
    // With the factor on, this route's own sign-in would stop halfway, without a session.
    await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 0 WHERE id = ?').bind(userId).run();
    await h.admin.signIn("destadmin");
    await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(userId).run();
  };
  /** No counts, and a session: a test may have ended the last one. */
  const fresh = async () => { sent = []; await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); await signIn(); };

  test("nothing is sent without it, or when it does not match", async () => {
    await fresh();
    for (const body of [{}, { channel: "sms" }, { channel: "fax", confirm: "5678" }, { channel: "sms", confirm: 5678 }]) {
      expect(await outcome(await send(body))).toEqual([400, "destination_required"]);
    }
    for (const body of [
      { channel: "sms", confirm: "5679" }, { channel: "sms", confirm: "" }, { channel: "sms", confirm: "01012345678" },
      { channel: "email", confirm: "other@harden.test" }, { channel: "email", confirm: "5678" },
    ]) {
      const response = await send(body);
      expect(response.status).toBe(400);
      const text = await response.text();
      expect(text).toContain("destination_mismatch");
      expect(text).not.toMatch(/5678|destadmin/);
      await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
    }
    expect(sent).toEqual([]);
  });

  test("a match sends it there and nowhere else, even with a verified phone on file", async () => {
    await fresh();
    expect((await send({ channel: "sms", confirm: "56-78" })).status).toBe(200);
    expect(sent.map((one) => one.via)).toEqual(["sms"]);
    expect((await send({ channel: "email", confirm: ` ${EMAIL.toUpperCase()} ` })).status).toBe(200);
    expect(sent.map((one) => one.via)).toEqual(["sms", "mail"]);
  });

  test("a caller cannot set the channel itself", async () => {
    await fresh();
    expect((await send({ channel: "email", confirm: EMAIL }, { [OTP_CHANNEL_HEADER]: "sms" })).status).toBe(200);
    expect((await send({}, { [OTP_CHANNEL_HEADER]: "sms" })).status).toBe(400);
    expect(sent.map((one) => one.via)).toEqual(["mail"]);
  });

  test("ten tries an hour, including a guess that would match", async () => {
    await fresh();
    for (let i = 0; i < 10; i += 1) {
      const last = i % 3 === 2;
      expect((await send({ channel: "sms", confirm: String(1000 + i) })).status).toBe(last ? 401 : 400);
      if (last) await signIn();
    }
    const capped = await send({ channel: "sms", confirm: "5678" });
    expect(capped.status).toBe(429);
    expect(Number(capped.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(sent).toEqual([]);
  });

  test("the third miss ends the session, and nothing in between gives new guesses", async () => {
    await fresh();
    const first = await send({ channel: "sms", confirm: "0001" });
    expect(await first.json()).toEqual({ error: "번호가 맞지 않아요. 2번 더 틀리면 처음으로 돌아가요.", code: "destination_mismatch" });
    // The right email address is no way around: the phone's misses stay counted.
    expect((await send({ channel: "email", confirm: EMAIL })).status).toBe(200);
    expect(((await (await send({ channel: "sms", confirm: "0002" })).json()) as { error: string }).error).toContain("1번 더 틀리면");
    expect(await outcome(await send({ channel: "sms", confirm: "0003" }))).toEqual([401, "too_many_misses"]);
    expect(await (await h.admin.call("/api/auth/get-session")).json()).toBeNull();
    expect((await send({ channel: "sms", confirm: "5678" })).status).toBe(401);
    expect(sent.map((one) => one.via)).toEqual(["mail"]);

    // The right digits start the count again.
    await fresh();
    for (const confirm of ["0001", "0002"]) expect((await send({ channel: "sms", confirm })).status).toBe(400);
    expect((await send({ channel: "sms", confirm: "5678" })).status).toBe(200);
    expect((await send({ channel: "sms", confirm: "0001" })).status).toBe(400);
  });

  test("the same fixed mask is used for international numbers, only in an opted-in screen for the verified account", async () => {
    await fresh();
    const token = h.admin.token();
    const phone = 'UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = ? WHERE id = ?';
    const impersonator = 'UPDATE "session" SET "impersonatedBy" = ? WHERE token = ?';
    const sms = async (account: string, phoneHintForSession?: string) =>
      (await stepUpUiFor(h.env, account, ["sms"], [], { phoneHintForSession })).methods[0];
    try {
      for (const number of ["010-1234-5635", "+1 (212) 555-9935", "+49 1512 3456735"]) {
        await h.db.prepare(phone).bind(number, 1, userId).run();
        expect(await sms(userId, token)).toMatchObject({
          label: "(•••) ••••-••35번으로 인증 코드 받기",
          send: { hint: "35로 끝나는 번호의 뒷자리 4자리를 입력하세요.", confirm: { kind: "last4" } },
        });
      }
      for (const row of [await sms(userId), await sms(userId, "missing-session"), await sms("other-user", token)]) {
        expect(JSON.stringify(row)).not.toMatch(/•|35/);
      }
      await h.db.prepare(impersonator).bind(userId, token).run();
      expect(JSON.stringify(await sms(userId, token))).not.toMatch(/•|35/);
      await h.db.prepare(impersonator).bind(null, token).run();
      await h.db.prepare(phone).bind("010-1234-5635", 0, userId).run();
      expect(JSON.stringify(await sms(userId, token))).not.toMatch(/•|35/);
    } finally {
      await h.db.prepare(impersonator).bind(null, token).run();
      await h.db.prepare(phone).bind("01012345678", 1, userId).run();
    }
  });

  test("a phone that is not verified is not a destination, and a sender that is not set up says so", async () => {
    await fresh();
    await h.db.prepare('UPDATE "user" SET "phoneNumberVerified" = 0 WHERE id = ?').bind(userId).run();
    expect(await outcome(await send({ channel: "sms", confirm: "5678" }))).toEqual([400, "destination_mismatch"]);
    await h.db.prepare('UPDATE "user" SET "phoneNumberVerified" = 1 WHERE id = ?').bind(userId).run();
    delete (h.env as { MFA_SMS_WEBHOOK_URL?: string }).MFA_SMS_WEBHOOK_URL;
    expect(await outcome(await send({ channel: "sms", confirm: "5678" }))).toEqual([409, "delivery_unavailable"]);
    expect(sent).toEqual([]);
  });

  test("a Cloudflare deployment offers email only when Cloudflare can send, whatever test receiver is left over", () => {
    const env = { MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", MAIL_PROVIDER: "cloudflare" } as unknown as Env;
    expect(deliverable(env, "email")).toBeFalse();
    expect(deliverable({ ...env, ENABLE_DEV_MOCKS: "true" } as Env, "email")).toBeTrue();
    expect(deliverable({ ...env, MAIL_FROM: "a@a.example", EMAIL: { send: async () => ({}) } } as unknown as Env, "email")).toBeTrue();
  });

  test("delivery errors omit recipient data echoed by the SMS provider", async () => {
    const to = "01012345678";
    const before = globalThis.fetch;
    try {
      globalThis.fetch = (async () => Response.json({ message: `Bad recipient: ${to}` }, { status: 400 })) as typeof fetch;
      const twilio = { ...h.env, SMS_PROVIDER: "twilio", SMS_FROM: "+12025550123", SMS_TWILIO_ACCOUNT_SID: "test", SMS_TWILIO_AUTH_TOKEN: "test" } as Env;
      await expect(sendSms(twilio, { to, text: "Test" })).rejects.toMatchObject({ message: "Twilio SMS delivery failed: 400" });

      globalThis.fetch = (async () => Response.json({ failedMessageList: [{ statusMessage: `Bad recipient: ${to}` }] })) as typeof fetch;
      const solapi = { ...h.env, SMS_PROVIDER: "solapi", SMS_FROM: "01012345670", SMS_SOLAPI_API_KEY: "test", SMS_SOLAPI_API_SECRET: "test" } as Env;
      await expect(sendSms(solapi, { to, text: "Test" })).rejects.toMatchObject({ message: "Solapi did not accept the SMS message" });

      globalThis.fetch = (async () => Response.json({ code: to }, { status: 400 })) as typeof fetch;
      const koreaaitel = { ...h.env, SMS_PROVIDER: "koreaaitel", SMS_FROM: "01012345670", KAT_API_KEY: "test", KAT_ACCOUNT_ID: "test" } as Env;
      await expect(sendSms(koreaaitel, { to, text: "Test" })).rejects.toMatchObject({ message: "KoreaAiTel message failed with status 400" });
    } finally {
      globalThis.fetch = before;
    }
  });

  test("without a session nothing is said about any account", async () => {
    await fresh();
    const response = await h.browser().call("/api/auth/two-factor/send-otp", { method: "POST", body: { channel: "email", confirm: EMAIL } });
    expect(response.ok).toBeFalse();
    expect(await response.text()).not.toMatch(/destination|이메일/);
    expect(sent).toEqual([]);
  });
});
