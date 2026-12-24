/**
 * Header and envelope injection: a CR/LF, a second address or an angle
 * bracket in a recipient, sender or subject is refused before anything is
 * written to a provider, a MIME payload or an SMTP command.
 */

import { afterEach, describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { isMailAddress } from "../../src/mail/address";
import { deliverMessage } from "../../src/mail/send";
import { assertEnvelopeAddress, sendSmtpMail } from "../../src/mail/providers/smtp/client";
import { addressWithDisplayName, buildMimeMessage, encodeHeaderValue } from "../../src/mail/providers/smtp/mime";

const MESSAGE = { to: "recipient@example.test", subject: "Welcome", text: "Your code is 123456", from: "noreply@example.test" };
const INJECTED = [
  "victim@example.test\r\nBcc: attacker@evil.test",
  "victim@example.test\nRCPT TO:<attacker@evil.test>",
  "victim@example.test>\r\nRCPT TO:<attacker@evil.test",
  "victim@example.test, attacker@evil.test",
  "Victim <victim@example.test>",
  "<victim@example.test>",
  "victim@example.test;attacker@evil.test",
];

const originalFetch = globalThis.fetch;
let fetched: string[] = [];
afterEach(() => {
  globalThis.fetch = originalFetch;
  fetched = [];
});
function stubFetch(): void {
  globalThis.fetch = (async (input: unknown) => {
    fetched.push(String(input));
    return new Response("{}", { status: 200 });
  }) as typeof fetch;
}

describe("address checks", () => {
  test("only one plain mailbox passes", () => {
    expect(isMailAddress("jane@example.test")).toBe(true);
    for (const value of INJECTED) expect(isMailAddress(value)).toBe(false);
    expect(isMailAddress(`${"a".repeat(250)}@example.test`)).toBe(false);
  });
});

describe("MIME composition", () => {
  test("encodeHeaderValue refuses line breaks on both the ASCII and encoded paths", () => {
    expect(() => encodeHeaderValue("Hello\r\nBcc: attacker@evil.test")).toThrow("line breaks");
    expect(() => encodeHeaderValue("안녕\r\nBcc: attacker@evil.test")).toThrow("line breaks");
    expect(() => encodeHeaderValue("Hello\nX-Injected: 1")).toThrow("line breaks");
    expect(encodeHeaderValue("안녕")).toBe("=?UTF-8?Q?=EC=95=88=EB=85=95?=");
  });

  test("a subject, recipient or reply-to with a line break never becomes a header", () => {
    expect(() => buildMimeMessage({ ...MESSAGE, subject: "Hi\r\nBcc: attacker@evil.test" })).toThrow();
    for (const to of INJECTED) expect(() => buildMimeMessage({ ...MESSAGE, to })).toThrow();
    expect(() => buildMimeMessage({ ...MESSAGE, replyTo: "a@example.test, b@evil.test" })).toThrow();
    expect(() => buildMimeMessage({ ...MESSAGE, fromName: "Auth\r\nBcc: attacker@evil.test" })).toThrow();
  });

  test("a quote in a display name cannot close the quoted string", () => {
    expect(addressWithDisplayName('Ops "Team"', "noreply@example.test")).toBe('"Ops \\"Team\\"" <noreply@example.test>');
    const payload = buildMimeMessage({ ...MESSAGE, fromName: "Internal Auth" }, { messageId: "<x@example.test>" });
    expect(payload).toContain('From: "Internal Auth" <noreply@example.test>\r\n');
  });
});

describe("SMTP envelope", () => {
  test("CR, LF and angle brackets are refused before MAIL FROM / RCPT TO", () => {
    for (const value of INJECTED) expect(() => assertEnvelopeAddress(value, "The recipient")).toThrow();
    expect(assertEnvelopeAddress("jane@example.test", "The recipient")).toBe("jane@example.test");
  });

  test("sendSmtpMail refuses before opening a connection", async () => {
    const options = { host: "smtp.example.test", port: 587, transport: "starttls" as const };
    await expect(sendSmtpMail(options, { ...MESSAGE, to: INJECTED[1]! })).rejects.toThrow(/SMTP envelope|single plain mail address/);
    await expect(sendSmtpMail(options, { ...MESSAGE, from: "a@example.test>\r\nRSET" })).rejects.toThrow(/SMTP envelope|single plain mail address/);
  });
});

describe("every provider path", () => {
  const providers: Record<string, Record<string, string>> = {
    resend: { MAIL_PROVIDER: "resend", MAIL_RESEND_API_KEY: "re_key" },
    cloudflare: { MAIL_PROVIDER: "cloudflare" },
    maileroo: { MAIL_PROVIDER: "maileroo", MAIL_MAILEROO_API_KEY: "mk" },
    ses: { MAIL_PROVIDER: "ses", MAIL_SES_REGION: "us-east-1", MAIL_SES_ACCESS_KEY_ID: "AKID", MAIL_SES_SECRET_ACCESS_KEY: "secret" },
    webhook: {},
  };

  for (const [name, vars] of Object.entries(providers)) {
    test(`${name}: an injected recipient or subject is refused before any request`, async () => {
      stubFetch();
      const env = { AUTH_BASE_URL: "https://auth.example.test", ...vars } as unknown as Env;
      let sent = false;
      if (name === "cloudflare") env.EMAIL = { async send() { sent = true; return { messageId: "m1" }; } };
      const options = { purpose: "Invitation", ...(name === "webhook" ? { webhookUrl: "https://mail.example.test/record" } : {}) };
      for (const to of INJECTED) {
        await expect(deliverMessage(env, { ...MESSAGE, to }, options)).rejects.toThrow("single plain mail address");
      }
      await expect(deliverMessage(env, { ...MESSAGE, subject: "Hi\r\nBcc: attacker@evil.test" }, options)).rejects.toThrow("line breaks");
      await expect(deliverMessage(env, { ...MESSAGE, from: "a@example.test, b@evil.test" }, options)).rejects.toThrow("single plain mail address");
      await expect(deliverMessage(env, { ...MESSAGE, fromName: "Auth\nBcc: x@evil.test" }, options)).rejects.toThrow("line breaks");
      await expect(deliverMessage({ ...env, MAIL_FROM_NAME: "Auth\nBcc: x@evil.test" }, MESSAGE, options)).rejects.toThrow("line breaks");
      expect(sent).toBeFalse();
      expect(fetched).toEqual([]);
    });
  }

  test("a MAIL_REPLY_TO carrying a second address is refused", async () => {
    stubFetch();
    const env = { AUTH_BASE_URL: "https://auth.example.test", MAIL_PROVIDER: "resend", MAIL_RESEND_API_KEY: "re_key", MAIL_REPLY_TO: "a@example.test\r\nBcc: b@evil.test" } as unknown as Env;
    await expect(deliverMessage(env, MESSAGE, { purpose: "Invitation" })).rejects.toThrow("MAIL_REPLY_TO");
    expect(fetched).toEqual([]);
  });
});
