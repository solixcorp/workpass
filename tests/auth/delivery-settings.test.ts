import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { applySettings } from "../../src/settings/store";
import { sendOtpEmail } from "../../src/mfa/otp-senders";
import { invalidateDelivery, loadDelivery } from "../../src/delivery/store";
import { createTestD1 } from "../test-d1";

/** An administrator reads what a user allowed, when, and the device verdict at that moment. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2";
const CALLBACK = "https://wiki.example.com/callback";

describe("e-mail and SMS providers", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "activity-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let adminId = "";
  let clientId = "";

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
  const json = async (response: Response) => (await response.json()) as any;

  const authorizePath = () => `/api/auth/oauth2/authorize?${new URLSearchParams({
    client_id: clientId, redirect_uri: CALLBACK, response_type: "code", scope: "openid profile email",
    state: "s", code_challenge: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", code_challenge_method: "S256",
  })}`;

  const realFetch = globalThis.fetch;
  let sent: Array<{ url: string; headers: Headers; body: string }> = [];
  let answer: (url: string) => Response = () => new Response("{}", { status: 200 });
  const stub = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    sent.push({ url, headers: new Headers(init?.headers), body: String(init?.body ?? "") });
    return answer(url);
  };

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@delivery.test", name: "Admin", username: "delivadmin", password: PASSWORD },
    });
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "delivadmin", password: PASSWORD } })).status).toBe(200);
    globalThis.fetch = stub as typeof fetch;
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  const put = (kind: string, body: unknown) => call(`/api/admin/delivery/${kind}`, { method: "PUT", body });
  const sendTest = (kind: string, to: string) => call(`/api/admin/delivery/${kind}/test`, { method: "POST", body: { to } });

  test("the catalog lists the providers and nothing is configured to begin with", async () => {
    const view = await json(await call("/api/admin/delivery"));
    expect(view.email.source).toBe("none");
    expect(view.sms.source).toBe("none");
    expect(view.smsOtp).toEqual({ provider: "delivery", available: false });
    expect(view.catalog.email.map((p: any) => p.id)).toEqual(["resend", "smtp", "cloudflare", "maileroo", "ses"]);
    expect(view.catalog.sms.map((p: any) => p.id)).toEqual(["koreaaitel", "solapi", "twilio", "webhook"]);
    expect(view.canStoreSecrets).toBe(true);
  });

  test("values are checked before anything is stored", async () => {
    expect((await put("email", { provider: "nope", values: {}, secrets: {} })).status).toBe(400);
    expect((await put("email", { provider: "resend", values: { from: "not-an-address" }, secrets: { apiKey: "re_secret_key_123" } })).status).toBe(400);
    expect((await put("email", { provider: "resend", values: { from: "no-reply@delivery.test" }, secrets: {} })).status).toBe(400); // the key is required
    expect((await put("email", { provider: "smtp", values: { from: "a@delivery.test", host: "smtp.delivery.test", port: "99999" }, secrets: {} })).status).toBe(400);
    expect((await put("sms", { provider: "webhook", values: { url: "http://insecure.example" }, secrets: {} })).status).toBe(400);
    expect((await put("mail", { provider: "resend", values: {}, secrets: {} })).status).toBe(404);
    expect((await call("/api/admin/delivery")).status).toBe(200);
  });

  test("a saved e-mail provider sends, its key is never shown again, and a blank key keeps it", async () => {
    const saved = await put("email", { provider: "resend", values: { from: "no-reply@delivery.test", fromName: "Solix" }, secrets: { apiKey: "re_secret_key_123" } });
    expect(saved.status).toBe(200);
    const text = await (await call("/api/admin/delivery")).text();
    expect(text).not.toContain("re_secret_key_123");
    const view = JSON.parse(text);
    expect(view.email).toMatchObject({ source: "console", provider: "resend", values: { from: "no-reply@delivery.test" }, secretsSet: { apiKey: true } });
    const stored = await db.prepare("SELECT secrets FROM delivery_settings WHERE kind = 'email'").first<{ secrets: string }>();
    expect(stored!.secrets).not.toContain("re_secret_key_123");

    // Editing the sender without retyping the key keeps the key.
    expect((await put("email", { provider: "resend", values: { from: "alerts@delivery.test" }, secrets: {} })).status).toBe(200);
    sent = [];
    expect(await json(await sendTest("email", "someone@example.com"))).toEqual({ ok: true });
    expect(sent[0]!.url).toBe("https://api.resend.com/emails");
    expect(sent[0]!.headers.get("authorization")).toBe("Bearer re_secret_key_123");
    expect(JSON.parse(sent[0]!.body)).toMatchObject({ from: "WorkPass <alerts@delivery.test>", to: ["someone@example.com"] });
    expect((await json(await call("/api/admin/overview"))).services.find((s: any) => s.name === "메일 발송").state).toBe("ok");
  });

  test("a provider's refusal is reported without echoing the key", async () => {
    answer = () => new Response('{"message":"invalid api key re_secret_key_123"}', { status: 401 });
    const result = await json(await sendTest("email", "someone@example.com"));
    expect(result.ok).toBe(false);
    expect(result.error).toContain("401");
    expect(result.error).not.toContain("re_secret_key_123");
    answer = () => new Response("{}", { status: 200 });
  });

  test("SMS goes out through Twilio or Solapi with the right credentials", async () => {
    expect((await put("sms", { provider: "twilio", values: { accountSid: "AC123", from: "+12025550123" }, secrets: { authToken: "tok_abcdef" } })).status).toBe(200);
    sent = [];
    expect(await json(await sendTest("sms", "01012345678"))).toEqual({ ok: true });
    expect(sent[0]!.url).toBe("https://api.twilio.com/2010-04-01/Accounts/AC123/Messages.json");
    expect(sent[0]!.headers.get("authorization")).toBe(`Basic ${btoa("AC123:tok_abcdef")}`);
    const form = new URLSearchParams(sent[0]!.body);
    expect(form.get("To")).toBe("+821012345678"); // Twilio is sent the international form
    expect(form.get("From")).toBe("+12025550123");

    expect((await put("sms", { provider: "solapi", values: { apiKey: "NCSKEY", from: "0212345678" }, secrets: { apiSecret: "solapi_secret" } })).status).toBe(200);
    sent = [];
    expect(await json(await sendTest("sms", "01012345678"))).toEqual({ ok: true });
    expect(sent[0]!.url).toBe("https://api.solapi.com/messages/v4/send-many/detail");
    expect(sent[0]!.headers.get("authorization")).toMatch(/^HMAC-SHA256 apiKey=NCSKEY, date=.+, salt=[0-9a-f]{32}, signature=[0-9a-f]{64}$/);
    expect(JSON.parse(sent[0]!.body).messages[0]).toMatchObject({ to: "01012345678", from: "0212345678", type: "SMS", autoTypeDetect: false, country: "82" });
    // Numbers are written as 010XXXXXXXX; the international form is refused.
    expect((await sendTest("sms", "+14155550123")).status).toBe(400);
    expect((await sendTest("sms", "+821012345678")).status).toBe(400);
    expect((await sendTest("sms", "010-1234")).status).toBe(400);

    // Switching provider drops the old provider's secrets: they must be given again.
    expect((await put("sms", { provider: "twilio", values: { accountSid: "AC123", from: "+12025550123" }, secrets: {} })).status).toBe(400);
  });

  test("a server SMS cutover preserves the old provider and honors later console changes", async () => {
    const sms = { provider: "solapi", values: { apiKey: "NCSKEY", from: "0212345678" }, secrets: { apiSecret: "solapi_secret" } };
    expect((await put("sms", sms)).status).toBe(200);
    await db.prepare("UPDATE delivery_settings SET updated_at = '2020-01-01T00:00:00.000Z' WHERE kind = 'sms'").run();
    invalidateDelivery(env);
    const stored = () => db.prepare("SELECT * FROM delivery_settings WHERE kind = 'sms'").first();
    const before = await stored();
    Object.assign(env, { SMS_PROVIDER: "koreaaitel", SMS_CONSOLE_SINCE: "2021-01-01T00:00:00.000Z",
      KAT_API_KEY: "server-key", KAT_ACCOUNT_ID: "ACtest", SMS_FROM: "07012345678" });
    try {
      expect((await json(await call("/api/admin/delivery"))).sms).toMatchObject({ source: "deployment", provider: "koreaaitel", available: true });
      expect((await applySettings(env)).SMS_PROVIDER).toBe("koreaaitel");
      answer = () => Response.json({ messageId: "MG1", status: "queued" }, { status: 201 });
      sent = [];
      expect(await json(await sendTest("sms", "01012345678"))).toEqual({ ok: true });
      expect(sent.map(({ url }) => url)).toEqual(["https://api.koreaaitel.com/v1/accounts/ACtest/messages"]);
      expect(JSON.parse(sent[0]!.body).From).toBe(env.SMS_FROM);
      expect(await stored()).toEqual(before);
      expect((await loadDelivery({ ...env, SMS_CONSOLE_SINCE: undefined }, "sms"))?.provider).toBe("solapi");
      expect((await put("sms", sms)).status).toBe(200);
      expect((await applySettings(env)).SMS_PROVIDER).toBe("solapi");
    } finally {
      answer = () => new Response("{}", { status: 200 });
      delete env.SMS_PROVIDER;
      delete env.SMS_CONSOLE_SINCE;
      delete env.KAT_API_KEY;
      delete env.KAT_ACCOUNT_ID;
      delete env.SMS_FROM;
    }
  });

  test("KoreaAI Tel is chosen in the console: messages go out with its key, and codes use Verify with it", async () => {
    const values = { accountId: "AC1a2b3c4d", from: "070-1234-5678" };
    expect((await put("sms", { provider: "koreaaitel", values, secrets: {} })).status).toBe(400);
    for (const wrong of [{ accountId: "../x" }, { from: "WorkPass" }]) expect((await put("sms", { provider: "koreaaitel", values: { ...values, ...wrong }, secrets: { apiKey: "kat-private-key" } })).status).toBe(400);
    expect((await put("sms", { provider: "koreaaitel", values, secrets: { apiKey: "kat-private-key" } })).status).toBe(200);
    const text = await (await call("/api/admin/delivery")).text();
    expect(text).not.toContain("kat-private-key");
    expect(JSON.parse(text)).toMatchObject({ sms: { provider: "koreaaitel", available: true, secretsSet: { apiKey: true } }, smsOtp: { provider: "koreaaitel", available: true } });

    answer = () => Response.json({ messageId: "MG1", status: "queued" }, { status: 201 });
    sent = [];
    expect(await json(await sendTest("sms", "01012345678"))).toEqual({ ok: true });
    expect(sent[0]!.url).toBe("https://api.koreaaitel.com/v1/accounts/AC1a2b3c4d/messages");
    expect(sent[0]!.headers.get("authorization")).toBe("Bearer kat-private-key");
    expect(JSON.parse(sent[0]!.body)).toEqual({ To: "01012345678", From: "07012345678", Body: expect.stringContaining("테스트 문자") });

    // A refusal says what to do about it; one that is accepted and failed at once is a failure too.
    answer = () => Response.json({ error: "kat-private-key", code: "overseas_ip_blocked" }, { status: 403 });
    const refused = await json(await sendTest("sms", "01012345678"));
    expect(refused).toEqual({ ok: false, error: expect.stringContaining("해외 IP") });
    answer = () => Response.json({ error: "kat-private-key", code: "something_new" }, { status: 422 });
    expect((await json(await sendTest("sms", "01012345678"))).error).toContain("422");
    answer = () => Response.json({ status: "failed", failureCode: "invalid_number" }, { status: 201 });
    expect((await json(await sendTest("sms", "01012345678"))).ok).toBe(false);
    answer = () => new Response("{}", { status: 200 });

    // A deployment that has codes sent by the general provider keeps doing so.
    env.SMS_OTP_PROVIDER = "delivery";
    try {
      expect((await json(await call("/api/admin/delivery"))).smsOtp).toEqual({ provider: "delivery", available: true });
    } finally {
      delete env.SMS_OTP_PROVIDER;
    }
  });

  test("Verify configuration stays private and independent of console SMS tests", async () => {
    expect((await put("sms", { provider: "solapi", values: { apiKey: "NCSKEY", from: "0212345678" }, secrets: { apiSecret: "solapi_secret" } })).status).toBe(200);
    expect((await json(await call("/api/admin/delivery"))).smsOtp).toEqual({ provider: "delivery", available: true });
    env.SMS_OTP_PROVIDER = "koreaaitel";
    try {
      expect((await json(await call("/api/admin/delivery"))).smsOtp).toEqual({ provider: "koreaaitel", available: false });
      env.KAT_API_KEY = "verify-test-private-key";
      env.KAT_VERIFY_FROM = "07011112222";
      const text = await (await call("/api/admin/delivery")).text();
      expect(text).not.toContain(env.KAT_API_KEY);
      expect(text).not.toContain(env.KAT_VERIFY_FROM);
      expect(JSON.parse(text)).toMatchObject({ smsOtp: { provider: "koreaaitel", available: true }, sms: { provider: "solapi" } });
      sent = [];
      expect(await json(await sendTest("sms", "01012345678"))).toEqual({ ok: true });
      expect(sent.map(({ url }) => url)).toEqual(["https://api.solapi.com/messages/v4/send-many/detail"]);
    } finally {
      delete env.SMS_OTP_PROVIDER;
      delete env.KAT_API_KEY;
      delete env.KAT_VERIFY_FROM;
    }
  });

  test("secrets cannot be stored without a sealing key, and reset goes back to the deployment", async () => {
    const key = env.AEAD_SEALING_KEY;
    delete (env as any).AEAD_SEALING_KEY;
    expect((await put("email", { provider: "maileroo", values: { from: "a@delivery.test" }, secrets: { apiKey: "mk_123456" } })).status).toBe(409);
    (env as any).AEAD_SEALING_KEY = key;

    expect((await call("/api/admin/delivery/email", { method: "DELETE" })).status).toBe(200);
    expect((await call("/api/admin/delivery/email", { method: "DELETE" })).status).toBe(404);
    expect((await json(await call("/api/admin/delivery"))).email.source).toBe("none");
    expect((await json(await sendTest("email", "someone@example.com"))).ok).toBe(false);
  });

  test("a binding deployment ignores stale Resend settings and allows sender edits without secrets", async () => {
    const resend = { provider: "resend", values: { from: "old@delivery.test" }, secrets: { apiKey: "re_old_key" } };
    expect((await put("email", resend)).status).toBe(200);
    const messages: unknown[] = [];
    sent = [];
    env.MAIL_PROVIDER = "cloudflare";
    env.MAIL_FROM = "noreply@delivery.test";
    try {
      expect((await json(await call("/api/admin/delivery"))).email).toMatchObject({ provider: "cloudflare", available: false });
      expect((await json(await sendTest("email", "user@delivery.test"))).ok).toBeFalse();
      expect((await put("email", { provider: "cloudflare", values: { from: env.MAIL_FROM } })).status).toBe(409);
      env.EMAIL = { async send(message) { messages.push(message); return { messageId: "mock-id" }; } };
      const view = await json(await call("/api/admin/delivery"));
      expect(view.catalog.email).toMatchObject([{ id: "cloudflare", fields: [] }]);
      expect(view.email).toMatchObject({ provider: "cloudflare", source: "deployment", available: true, values: { from: env.MAIL_FROM }, secretsSet: {} });
      expect((await put("email", resend)).status).toBe(409);
      await sendOtpEmail(await applySettings(env), { to: "user@delivery.test", otp: "123456", userId: "u1", minutes: 3 });
      expect(messages[0]).toMatchObject({ from: { email: env.MAIL_FROM, name: "WorkPass" }, text: expect.stringContaining("123456") });
      const values = { from: "auth@delivery.test", fromName: "Auth", replyTo: "support@delivery.test" };
      expect((await put("email", { provider: "cloudflare", values })).status).toBe(200);
      expect((await json(await call("/api/admin/delivery"))).email).toMatchObject({ source: "console", values, available: true });
      expect(await json(await sendTest("email", "someone@example.com"))).toEqual({ ok: true });
      expect(messages[1]).toMatchObject({ from: { email: values.from, name: values.fromName }, replyTo: values.replyTo });
      expect(sent).toHaveLength(0);
      expect(await db.prepare("SELECT secrets FROM delivery_settings WHERE kind = 'email'").first("secrets")).toBe("");
      expect((await call("/api/admin/delivery/email", { method: "DELETE" })).status).toBe(200);
      expect((await json(await call("/api/admin/delivery"))).email.values.from).toBe(env.MAIL_FROM);
    } finally {
      delete env.MAIL_PROVIDER;
      delete env.MAIL_FROM;
      delete env.EMAIL;
    }
  });

  test("a stored secret stays with the destination it was given for", async () => {
    const smtp = (values: Record<string, string>, secrets: Record<string, unknown> = {}) =>
      put("email", { provider: "smtp", values: { host: "smtp.delivery.test", security: "starttls", username: "mailer", from: "a@delivery.test", ...values }, secrets });
    const storedPassword = async () => (await loadDelivery(env, "email", true))?.secrets.password ?? null;
    expect((await smtp({}, { password: "first-password" })).status).toBe(200);

    // Nothing about the destination: no question asked. The port that was left out is 587, said or not.
    expect((await smtp({ fromName: "Solix", from: "b@delivery.test", username: "other" })).status).toBe(200);
    expect((await smtp({ port: "587" })).status).toBe(200);
    expect((await smtp({ host: "SMTP.delivery.test" })).status).toBe(200);
    for (const moved of [{ host: "smtp.elsewhere.test" }, { port: "2525" }, { security: "implicit_tls" }, { security: "off" }, { security: "off", port: "587" }]) {
      const refused = await smtp(moved);
      expect([moved, refused.status]).toEqual([moved, 400]);
      const body = await json(refused);
      expect(body).toMatchObject({ code: "secret_required", field: "password" });
      expect(body.error).toContain("다시 채워야 해요");
    }
    expect((await json(await call("/api/admin/delivery"))).email.values).toMatchObject({ host: "SMTP.delivery.test", port: "587", security: "starttls" });
    expect(await storedPassword()).toBe("first-password");

    // Giving it again, or giving it up, goes through.
    expect((await smtp({ host: "smtp.elsewhere.test" }, { password: "second-password" })).status).toBe(200);
    expect(await storedPassword()).toBe("second-password");
    expect((await smtp({ host: "smtp.third.test" }, { password: null })).status).toBe(200);
    expect(await storedPassword()).toBeNull();
    // With nothing stored there is nothing to ask for.
    expect((await smtp({ host: "smtp.fourth.test" })).status).toBe(200);
  });

  test("SES and webhook secrets follow the address, fixed services never ask", async () => {
    const ses = (values: Record<string, string>, secrets: Record<string, unknown> = {}) => put("email", { provider: "ses", values: { region: "ap-northeast-2", from: "a@delivery.test", ...values }, secrets });
    expect((await ses({}, { accessKeyId: "AKIA", secretAccessKey: "ses-secret" })).status).toBe(200);
    expect((await ses({ fromName: "Solix" })).status).toBe(200);
    // The region's own address, written out, is the same place.
    expect((await ses({ endpoint: "https://email.ap-northeast-2.amazonaws.com/" })).status).toBe(200);
    expect(await json(await ses({ endpoint: "https://ses.elsewhere.test" }))).toMatchObject({ code: "secret_required", field: "accessKeyId" });
    expect(await json(await ses({ endpoint: "https://ses.elsewhere.test" }, { accessKeyId: "AKIA" }))).toMatchObject({ code: "secret_required", field: "secretAccessKey" });
    expect((await ses({ region: "us-east-1" })).status).toBe(400);

    const hook = (url: string, secrets: Record<string, unknown> = {}) => put("sms", { provider: "webhook", values: { url }, secrets });
    expect((await hook("https://sms.delivery.test/send", { token: "hook-token" })).status).toBe(200);
    expect((await hook("https://SMS.delivery.test/send")).status).toBe(200);
    for (const url of ["https://sms.elsewhere.test/send", "https://sms.delivery.test/other", "https://sms.delivery.test:8443/send"]) expect(await json(await hook(url))).toMatchObject({ code: "secret_required", field: "token" });
    expect((await hook("https://sms.elsewhere.test/send", { token: "new-token" })).status).toBe(200);

    expect((await put("sms", { provider: "twilio", values: { accountSid: "AC123", from: "+12025550123" }, secrets: { authToken: "tok_abcdef" } })).status).toBe(200);
    expect((await put("sms", { provider: "twilio", values: { accountSid: "AC123", from: "+12025550199" }, secrets: {} })).status).toBe(200);
  });

  test("an SMTP port that was left out is stored as the usual one of its encryption", async () => {
    for (const [security, port] of [["implicit_tls", "465"], ["starttls", "587"], ["off", "25"], ["", "587"]] as const) {
      expect((await put("email", { provider: "smtp", values: { host: "smtp.delivery.test", from: "a@delivery.test", security }, secrets: { password: "pw-123456" } })).status).toBe(200);
      expect([security, (await loadDelivery(env, "email", true))?.values.port]).toEqual([security, port]);
    }
    // What was stored without a port before keeps its password while nothing changes, and stays encrypted.
    const { secrets } = (await db.prepare("SELECT secrets FROM delivery_settings WHERE kind = 'email'").first<{ secrets: string }>())!;
    const old = async (security: string) => {
      await db.prepare("UPDATE delivery_settings SET config = ?, secrets = ? WHERE kind = 'email'").bind(JSON.stringify({ host: "smtp.delivery.test", from: "a@delivery.test", security }), secrets).run();
      invalidateDelivery(env);
    };
    const save = (values: Record<string, string>) => put("email", { provider: "smtp", values: { host: "smtp.delivery.test", from: "a@delivery.test", ...values }, secrets: {} });
    await old("starttls");
    expect((await save({ security: "starttls" })).status).toBe(200);
    await old("off");
    expect((await save({ security: "off" })).status).toBe(400);
    expect((await save({ security: "off", port: "465" })).status).toBe(200);
    for (const port of ["abc", "0", "6379", "99999"]) expect((await save({ security: "starttls", port })).status).toBe(400);
  });

  test("what the console shows is said in its own tone", async () => {
    const key = env.AEAD_SEALING_KEY;
    delete (env as any).AEAD_SEALING_KEY;
    const answers = [
      await put("sms", { provider: "solapi", values: { apiKey: "NCSKEY", from: "0212345678" }, secrets: { apiSecret: "solapi_secret" } }),
    ];
    (env as any).AEAD_SEALING_KEY = key;
    expect(answers[0]!.status).toBe(409);
    answers.push(
      await put("fax", {}), await put("email", { provider: "nope" }), await put("email", { provider: "resend", values: { from: "x" }, secrets: { apiKey: "k" } }),
      await put("email", { provider: "resend", values: { from: "a@delivery.test" }, secrets: {} }), await put("sms", { provider: "webhook", values: { url: "http://a.test" } }), await sendTest("sms", "1"), await sendTest("email", "x"),
    );
    for (const answer of answers) {
      const { error } = await json(answer);
      expect(error).toEndWith("요.");
      expect(error).not.toMatch(/니다|AEAD|배포 설정/);
    }
    const { catalog } = await json(await call("/api/admin/delivery"));
    expect(JSON.stringify(catalog)).not.toContain("니다");
  });

  test("it is for administrators only", async () => {
    jar.clear();
    expect((await call("/api/admin/delivery")).status).toBe(401);
    expect((await put("email", { provider: "resend", values: {}, secrets: {} })).status).toBe(401);
    expect((await sendTest("email", "a@b.test")).status).toBe(401);
  });
});
