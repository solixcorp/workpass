import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { OTP_CHANNEL_HEADER } from "../../src/mfa/otp-destination";
import type { Env } from "../../src/env";
import { deliverable } from "../../src/mfa/otp-destination";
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
  const fresh = async () => { sent = []; await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); };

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

  test("four digits cannot be found by trying: ten tries an hour, the right one included", async () => {
    await fresh();
    for (let i = 0; i < 10; i += 1) expect((await send({ channel: "sms", confirm: String(1000 + i) })).status).toBe(400);
    const capped = await send({ channel: "sms", confirm: "5678" });
    expect(capped.status).toBe(429);
    expect(Number(capped.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(sent).toEqual([]);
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

  test("without a session nothing is said about any account", async () => {
    await fresh();
    const response = await h.browser().call("/api/auth/two-factor/send-otp", { method: "POST", body: { channel: "email", confirm: EMAIL } });
    expect(response.ok).toBeFalse();
    expect(await response.text()).not.toMatch(/destination|이메일/);
    expect(sent).toEqual([]);
  });
});
