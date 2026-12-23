/**
 * Outbound delivery destinations: mail relays, SES endpoints, SMS and
 * notification webhooks may not point at loopback, private, link-local or
 * internal-only hosts — checked when the console saves them and again at
 * send time (environment values never pass the console). Webhook fetches do
 * not follow redirects, and the console's test button reports a status code,
 * never the provider's own words.
 */

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import { ensureApplicationTables } from "../../src/db/schema";
import {
  assertOutboundHttpsUrl,
  OutboundDestinationError,
  outboundHostProblem,
  smtpDestinationProblem,
} from "../../src/delivery/outbound";
import type { Env } from "../../src/env";
import { deliverMessage } from "../../src/mail/send";
import { dispatchPendingEventNotifications, validateTransports } from "../../src/policies/notifications";
import { sendSms } from "../../src/sms/provider";
import { createTestD1 } from "../test-d1";

const INTERNAL_HOSTS = [
  "127.0.0.1", "127.8.9.10", "0.0.0.0", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
  "169.254.169.254", "100.64.0.1", "100.127.255.254", "224.0.0.1", "255.255.255.255",
  "[::1]", "[::]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[fc00::1]", "[fd12:3456::1]", "[fe80::1]", "[ff02::1]",
  "[64:ff9b::a9fe:a9fe]", "[2002:a9fe:a9fe::1]",
  "localhost", "LOCALHOST", "api.localhost", "printer.local", "metadata.google.internal", "nas.lan", "router.home.arpa",
  "intranet", "localhost.",
];
const PUBLIC_HOSTS = ["api.resend.com", "smtp.example.test", "hooks.example.com", "8.8.8.8", "172.32.0.1", "100.128.0.1", "[2606:4700::1111]"];

describe("destination rules", () => {
  test("internal literals and names are refused, public ones pass", () => {
    for (const host of INTERNAL_HOSTS) expect([host, outboundHostProblem(host)]).not.toEqual([host, null]);
    for (const host of PUBLIC_HOSTS) expect([host, outboundHostProblem(host)]).toEqual([host, null]);
  });

  test("HTTP endpoints must be https to a public host, after URL normalization", () => {
    expect(() => assertOutboundHttpsUrl("http://hooks.example.com/x", "URL")).toThrow("https");
    for (const url of [
      "https://127.0.0.1/x", "https://2130706433/x", "https://0x7f.1/x", "https://127.1/x", "https://[::ffff:127.0.0.1]/",
      "https://169.254.169.254/latest/meta-data/", "https://localhost:8443/", "https://metadata/", "not a url",
    ]) {
      expect(() => assertOutboundHttpsUrl(url, "URL")).toThrow(OutboundDestinationError);
    }
    expect(assertOutboundHttpsUrl("https://hooks.example.com/x", "URL").hostname).toBe("hooks.example.com");
  });

  test("SMTP hosts follow the same rules and ports are mail ports only", () => {
    for (const host of ["127.0.0.1", "2130706433", "0x7f.1", "localhost", "10.0.0.5", "::1", "[::1]", "smtp", "smtp.internal"]) {
      expect([host, smtpDestinationProblem(host, 587)]).not.toEqual([host, null]);
    }
    for (const host of ["smtp.example.com:25", "smtp.example.com/x", "user@smtp.example.com", ""]) {
      expect(smtpDestinationProblem(host, 587)).not.toBeNull();
    }
    for (const port of [22, 80, 443, 3306, 6379, 11211]) expect(smtpDestinationProblem("smtp.example.com", port)).toContain("port");
    for (const port of [25, 465, 587, 2525]) expect(smtpDestinationProblem("smtp.example.com", port)).toBeNull();
  });
});

const realFetch = globalThis.fetch;
let calls: Array<{ url: string; init?: RequestInit }> = [];
function stubFetch(status = 200, body = "{}"): void {
  globalThis.fetch = (async (input: unknown, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(body, { status });
  }) as typeof fetch;
}

describe("send-time checks (environment-provided values)", () => {
  afterEach(() => {
    globalThis.fetch = realFetch;
    calls = [];
  });

  test("an SMS webhook pointing inside is refused without a request; a public one never follows redirects", async () => {
    stubFetch();
    for (const url of ["https://127.0.0.1/sms", "https://[::1]/sms", "https://sms.internal/send", "http://sms.example.com/send"]) {
      await expect(sendSms({ MFA_SMS_WEBHOOK_URL: url } as Env, { to: "01012345678", text: "hi" })).rejects.toThrow(OutboundDestinationError);
    }
    expect(calls).toEqual([]);
    await sendSms({ MFA_SMS_WEBHOOK_URL: "https://sms.example.com/send" } as Env, { to: "01012345678", text: "hi" });
    expect(calls[0]!.url).toBe("https://sms.example.com/send");
    expect(calls[0]!.init?.redirect).toBe("manual");
  });

  test("a redirect from the SMS webhook is a failure, not a second destination", async () => {
    stubFetch(302);
    await expect(sendSms({ MFA_SMS_WEBHOOK_URL: "https://sms.example.com/send" } as Env, { to: "01012345678", text: "hi" })).rejects.toThrow("302");
  });

  const message = { to: "jane@example.test", subject: "Hi", text: "Hello", from: "noreply@example.test" };

  test("an SES endpoint pointing inside is refused without a request", async () => {
    stubFetch();
    const base = { AUTH_BASE_URL: "https://auth.example.test", MAIL_PROVIDER: "ses", MAIL_SES_REGION: "us-east-1", MAIL_SES_ACCESS_KEY_ID: "AKID", MAIL_SES_SECRET_ACCESS_KEY: "secret" };
    for (const endpoint of ["https://169.254.169.254", "https://localhost:4566", "http://email.us-east-1.amazonaws.com"]) {
      await expect(deliverMessage({ ...base, MAIL_SES_ENDPOINT: endpoint } as unknown as Env, message, { purpose: "OTP" })).rejects.toThrow(OutboundDestinationError);
    }
    // A region cannot smuggle a different host into the default endpoint either.
    await expect(deliverMessage({ ...base, MAIL_SES_REGION: "x.localhost#" } as unknown as Env, message, { purpose: "OTP" })).rejects.toThrow();
    expect(calls).toEqual([]);
    await deliverMessage(base as unknown as Env, message, { purpose: "OTP" });
    expect(calls[0]!.url).toBe("https://email.us-east-1.amazonaws.com/v2/email/outbound-emails");
    expect(calls[0]!.init?.redirect).toBe("manual");
  });

  test("an SMTP relay on an internal host or a non-mail port is refused before connecting", async () => {
    const base = { AUTH_BASE_URL: "https://auth.example.test", MAIL_PROVIDER: "smtp" };
    for (const [host, port] of [["127.0.0.1", "587"], ["10.0.0.5", "25"], ["localhost", "465"], ["redis.example.com", "6379"]]) {
      await expect(deliverMessage({ ...base, MAIL_SMTP_HOST: host, MAIL_SMTP_PORT: port } as unknown as Env, message, { purpose: "OTP" }))
        .rejects.toThrow(OutboundDestinationError);
    }
  });
});

describe("notification webhooks", () => {
  afterEach(() => {
    globalThis.fetch = realFetch;
    calls = [];
  });

  test("rules refuse internal webhook URLs and malformed recipients", () => {
    for (const url of ["https://localhost/hook", "https://10.0.0.1/hook", "https://[::1]/hook", "https://169.254.169.254/", "https://hooks/x"]) {
      expect(() => validateTransports([{ kind: "webhook", url }])).toThrow("public https URL");
    }
    expect(() => validateTransports([{ kind: "email", to: "a@example.test, b@evil.test" }])).toThrow("recipient");
    expect(validateTransports([{ kind: "webhook", url: "https://hooks.example.com/x" }])).toEqual([{ kind: "webhook", url: "https://hooks.example.com/x" }]);
  });

  test("dispatch re-checks stored URLs and never follows redirects", async () => {
    const db = createTestD1().db;
    const env = { DB: db, AUTH_BASE_URL: "https://idp.test" } as never;
    await ensureApplicationTables({ DB: db } as never);
    stubFetch(204, "");
    const eventId = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO audit_events (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, log_pos, content_hash)
       VALUES (?, '2026-01-01T00:00:00Z', NULL, NULL, 'authentication.opaque.login', 'success', '/x', 1, 'h')`,
    ).bind(eventId).run();
    // A rule stored before the check existed, pointing at the metadata service.
    for (const [name, url] of [["internal", "https://169.254.169.254/latest"], ["public", "https://hooks.example.com/events"]]) {
      const ruleId = crypto.randomUUID();
      await db.prepare(
        `INSERT INTO notification_rules (id, name, transports, enabled, created_by, created_at) VALUES (?, ?, ?, 1, 'admin', '2026-01-01T00:00:00Z')`,
      ).bind(ruleId, name, JSON.stringify([{ kind: "webhook", url }])).run();
      await db.prepare(
        "INSERT INTO pending_event_notifications (id, rule_id, event_id, attempts, created_at) VALUES (?, ?, ?, 0, '2026-01-01T00:00:00Z')",
      ).bind(crypto.randomUUID(), ruleId, eventId).run();
    }
    const summary = await dispatchPendingEventNotifications(env);
    expect(summary).toEqual({ dispatched: 1, skipped: 1 });
    expect(calls.map((call) => call.url)).toEqual(["https://hooks.example.com/events"]);
    expect(calls[0]!.init?.redirect).toBe("manual");
    expect(new Headers(calls[0]!.init?.headers).has("X-WorkPass-Signature")).toBe(false);

    const publicRule = await db.prepare("SELECT id FROM notification_rules WHERE name = 'public'").first<{ id: string }>();
    const signatures: string[] = [];
    for (const secrets of [
      { AUTH_SECRET: "signing-secret", AUDIT_CHAIN_SECRET: "other-secret" },
      { AUDIT_CHAIN_SECRET: "signing-secret" },
      { AUTH_SECRET: "other-secret" },
    ]) {
      await db.prepare("INSERT INTO pending_event_notifications (id, rule_id, event_id, attempts, created_at) VALUES (?, ?, ?, 0, '2026-01-01T00:00:00Z')")
        .bind(crypto.randomUUID(), publicRule!.id, eventId).run();
      calls = [];
      await dispatchPendingEventNotifications({ DB: db, ...secrets } as Env, 1_700_000_000_000);
      expect(calls).toHaveLength(1);
      signatures.push(new Headers(calls[0]!.init?.headers).get("X-WorkPass-Signature") ?? "");
    }
    expect(signatures[0]).toMatch(/^t=1700000000,v1=[0-9a-f]{64}$/);
    expect(signatures[1]).toBe(signatures[0]);
    expect(signatures[2]).not.toBe(signatures[0]);
  });
});

describe("console delivery settings", () => {
  const ORIGIN = "http://127.0.0.1:8787";
  const PASSWORD = "Activity-7d9Kpw9zL2";
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "outbound-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  } as unknown as Env;
  const jar = new Map<string, string>();

  async function call(path: string, init?: { method?: string; body?: unknown; headers?: Record<string, string> }) {
    const headers: Record<string, string> = { ...(init?.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init?.method && init.method !== "GET") headers.Origin = ORIGIN;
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
  const put = (kind: string, body: unknown) => call(`/api/admin/delivery/${kind}`, { method: "PUT", body });
  const sendTest = async (kind: string, to: string) =>
    (await (await call(`/api/admin/delivery/${kind}/test`, { method: "POST", body: { to } })).json()) as { ok: boolean; error?: string };

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@outbound.test", name: "Admin", username: "outboundadmin", password: PASSWORD },
    });
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "outboundadmin", password: PASSWORD } })).status).toBe(200);
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("internal relays, endpoints and webhooks are refused when saved", async () => {
    const from = "noreply@outbound.test";
    expect((await put("email", { provider: "smtp", values: { from, host: "127.0.0.1", port: "587" }, secrets: {} })).status).toBe(400);
    expect((await put("email", { provider: "smtp", values: { from, host: "localhost", port: "25" }, secrets: {} })).status).toBe(400);
    expect((await put("email", { provider: "smtp", values: { from, host: "10.0.0.8" }, secrets: {} })).status).toBe(400);
    const badPort = await put("email", { provider: "smtp", values: { from, host: "smtp.outbound.test", port: "6379" }, secrets: {} });
    expect(badPort.status).toBe(400);
    expect(((await badPort.json()) as { error: string }).error).toContain("2525");
    expect((await put("email", { provider: "ses", values: { from, region: "us-east-1", endpoint: "https://169.254.169.254" }, secrets: { accessKeyId: "AKID", secretAccessKey: "secret" } })).status).toBe(400);
    expect((await put("sms", { provider: "webhook", values: { url: "https://localhost/send" }, secrets: {} })).status).toBe(400);
    expect((await put("sms", { provider: "webhook", values: { url: "https://[fd00::1]/send" }, secrets: {} })).status).toBe(400);
    expect((await put("email", { provider: "smtp", values: { from, host: "smtp.outbound.test", port: "587" }, secrets: {} })).status).toBe(200);
  });

  test("a deployment-provided internal webhook is refused at test time without a request", async () => {
    stubFetch();
    (env as { MFA_SMS_WEBHOOK_URL?: string }).MFA_SMS_WEBHOOK_URL = "https://10.0.0.5/hook";
    const result = await sendTest("sms", "01012345678");
    delete (env as { MFA_SMS_WEBHOOK_URL?: string }).MFA_SMS_WEBHOOK_URL;
    expect(result.ok).toBe(false);
    expect(result.error).toContain("내부망");
    expect(calls).toEqual([]);
    calls = [];
  });

  test("the test button reports a status code, never the provider's answer", async () => {
    expect((await put("sms", { provider: "webhook", values: { url: "https://sms.outbound.test/send" }, secrets: {} })).status).toBe(200);
    stubFetch(500, "<html>internal admin banner: db=10.0.0.9 user=root</html>");
    const result = await sendTest("sms", "01012345678");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("500");
    expect(result.error).not.toContain("banner");
    expect(result.error).not.toContain("10.0.0.9");

    expect((await put("email", { provider: "resend", values: { from: "noreply@outbound.test" }, secrets: { apiKey: "re_outbound_key" } })).status).toBe(200);
    stubFetch(422, '{"message":"The noreply@outbound.test domain is not verified. Internal ref 7f3a"}');
    const mail = await sendTest("email", "someone@example.com");
    expect(mail.ok).toBe(false);
    expect(mail.error).toContain("422");
    expect(mail.error).not.toContain("Internal ref");
    expect(mail.error).not.toContain("re_outbound_key");
  });
});
