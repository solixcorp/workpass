import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { sendPhoneCode } from "../../src/users/phone-verification";

/** An administrator reads what a user allowed, when, and the device verdict at that moment. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2";
const CALLBACK = "https://wiki.example.com/callback";

describe("phone number verification", () => {
  const { db } = createTestD1();
  const mails: Array<{ to: string; subject: string; text: string }> = [];
  const env = {
    DB: db, AUTH_SECRET: "activity-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", MFA_SMS_WEBHOOK_URL: "https://sms.test/send",
    MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@activity.test",
    EMAIL: { async send(mail: { to: string; subject: string; text: string }) { mails.push(mail); return { messageId: "m" }; } },
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let adminId = "";
  let clientId = "";

  async function call(path: string, init?: { method?: string; body?: unknown; headers?: Record<string, string> }, runtimeEnv = env) {
    const headers: Record<string, string> = { ...(init?.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init?.method && init.method !== "GET") headers.Origin = ORIGIN;
    if (init?.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
      method: init?.method ?? "GET", headers, redirect: "manual",
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
    }), runtimeEnv, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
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
  const texts: Array<{ to: string; code: string }> = [];
  let smsFails = false;
  const katUrl = "https://api.koreaaitel.com/v2/verifications";
  let katFetch: ((url: string, body: Record<string, unknown>) => Promise<Response>) | undefined;
  const stub = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (katFetch && (url === katUrl || url.startsWith(`${katUrl}/`))) {
      return katFetch(url, JSON.parse(String(init?.body)));
    }
    if (url === "https://sms.test/send") {
      if (smsFails) return new Response("no", { status: 500 });
      texts.push(JSON.parse(String(init?.body)));
      return new Response("{}", { status: 200 });
    }
    throw new Error("Unexpected outbound request in phone verification test");
  };

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    adminId = (await json(await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@phone.test", name: "Admin", username: "phoneadmin", password: PASSWORD },
    }))).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "phoneadmin", password: PASSWORD } })).status).toBe(200);
    globalThis.fetch = stub as typeof fetch;
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  const send = () => call("/api/me/phone/send-code", { method: "POST", body: {} });
  const verify = (code: string) => call("/api/me/phone/verify", { method: "POST", body: { code } });
  const sendNew = (phoneNumber: string) => call("/api/me/phone/send-code", { method: "POST", body: { phoneNumber } });
  const verifyNew = (phoneNumber: string, code: string) => call("/api/me/phone/verify", { method: "POST", body: { phoneNumber, code } });
  const resetBudgets = () => db.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'profile-phone-%'").run();
  const age = (column: string, ms: number) => db.prepare(`UPDATE phone_verifications SET ${column} = ? WHERE user_id = ?`).bind(new Date(Date.now() + ms).toISOString(), adminId).run();

  async function katFixture() {
    const phone = "01011112222";
    const code = "019482";
    const katEnv = { ...env, KAT_API_KEY: "test-kat-key" };
    await resetBudgets();
    await db.prepare("DELETE FROM phone_verifications WHERE user_id = ?").bind(adminId).run();
    await db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 0 WHERE id = ?').bind(phone, adminId).run();
    const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
    let sequence = 0;
    const overrides: {
      create?: () => Response;
      check?: (verificationId: string) => Promise<Response>;
    } = {};
    katFetch = async (url, body) => {
      requests.push({ url, body });
      if (url === katUrl) {
        return overrides.create?.() ?? Response.json({
          verificationId: `VE${++sequence}`, status: "pending", to: body.to, channel: "sms", codeLength: 6,
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
        }, { status: 201 });
      }
      const verificationId = url.slice(katUrl.length + 1, -"/check".length);
      const valid = body.code === code;
      return overrides.check?.(verificationId) ?? Response.json({ verificationId, status: valid ? "verified" : "pending", valid });
    };
    return {
      code, phone, requests, overrides,
      send: (body = {}) => call("/api/me/phone/send-code", { method: "POST", body }, katEnv),
      verify: (body: { code: string; verificationId?: string; userId?: string }) => call("/api/me/phone/verify", { method: "POST", body }, katEnv),
      verified: () => db.prepare('SELECT "phoneNumberVerified" AS verified FROM "user" WHERE id = ?').bind(adminId).first<number>("verified"),
    };
  }

  test("only administrators may store an unverified number", async () => {
    expect((await send()).status).toBe(409);
    expect((await json(await call("/api/me/profile"))).smsAvailable).toBe(true);
    const refused = await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "01077778888" } });
    expect(refused.status).toBe(400);
    expect(await json(refused)).toMatchObject({ reason: "phone_verification_required" });
    expect((await call(`/api/admin/users/${adminId}/profile`, { method: "PUT", body: { phoneNumber: "01077778888" } })).status).toBe(200);
    // Spaces and hyphens are accepted and dropped; foreign numbers are refused.
    expect((await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "010 7777 8888" } })).status).toBe(200);
    expect((await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "+821077778888" } })).status).toBe(400);
    expect((await call("/api/me/profile", { method: "PUT", body: { phoneNumber: "+14155550123" } })).status).toBe(400);
    expect(((await (await call("/api/me/profile")).json()) as { phoneNumber: string }).phoneNumber).toBe("01077778888");
    expect((await json(await call("/api/me/profile"))).phoneVerified).toBe(false);
    expect((await verify("123456")).status).toBe(400); // no code requested yet
  });

  test("the right code verifies the number, the wrong ones are counted and stop", async () => {
    expect((await json(await send()))).toMatchObject({ sent: true, expiresInSeconds: 600 });
    expect(texts).toHaveLength(1);
    expect(texts[0]).toMatchObject({ to: "01077778888" });
    const code = texts[0]!.code;
    expect(code).toMatch(/^[0-9]{6}$/);
    const stored = await db.prepare("SELECT code_hash FROM phone_verifications WHERE user_id = ?").bind(adminId).first<{ code_hash: string }>();
    expect(stored!.code_hash).not.toContain(code);

    const wrong = code === "000000" ? "000001" : "000000";
    const first = await verify(wrong);
    expect(first.status).toBe(400);
    expect(await json(first)).toMatchObject({ reason: "wrong", attemptsLeft: 4 });
    expect((await verify("12ab")).status).toBe(400);
    expect((await json(await call("/api/me/profile"))).phoneVerified).toBe(false);

    expect(await json(await verify(code))).toEqual({ verified: true });
    expect((await json(await call("/api/me/profile"))).phoneVerified).toBe(true);
    // The code is used up, and a verified number is not verified twice.
    expect((await verify(code)).status).toBe(400);
    expect((await send()).status).toBe(409);
    const told = await db.prepare("SELECT title FROM user_notifications WHERE kind = 'phone_verified'").all<{ title: string }>();
    expect(told.results).toHaveLength(1);
    expect(mails.map((mail) => mail.subject)).toEqual(["2차 인증 수단이 추가됐어요: 휴대폰 번호 010-****-8888 (문자 코드)"]);
  });

  test("replacing a verified number requires reverification and a code for the new number", async () => {
    mails.length = 0;
    expect(await json(await sendNew("01099990000"))).toMatchObject({ code: "verification_required" });
    await grantEnrollGate(db);
    expect((await sendNew("010-9999-0000")).status).toBe(200);
    const code = texts.at(-1)!.code;
    expect(texts.at(-1)!.to).toBe("01099990000");
    expect(await json(await call("/api/me/profile"))).toMatchObject({ phoneNumber: "01077778888", phoneVerified: true });
    expect((await json(await verify(code))).reason).toBe("no_code");
    expect((await json(await verifyNew("01011112222", code))).reason).toBe("no_code");
    expect((await Promise.all([verifyNew("01099990000", code), verifyNew("01099990000", code)])).map((r) => r.status).sort()).toEqual([200, 400]);
    expect(await json(await call("/api/me/profile"))).toMatchObject({ phoneNumber: "01099990000", phoneVerified: true });
    expect(mails.map((mail) => mail.subject)).toEqual([
      "2차 인증 수단이 삭제됐어요: 휴대폰 번호 010-****-8888 (문자 코드)",
      "2차 인증 수단이 추가됐어요: 휴대폰 번호 010-****-0000 (문자 코드)",
    ]);
  });

  test("a taken number is disclosed after proof and closing the phone field blocks a pending replacement", async () => {
    await resetBudgets();
    await age("sent_at", -61_000);
    const phone = "01078787878";
    await db.prepare(`INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt", "phoneNumber")
      VALUES ('taken-phone', 'Person', 'taken@activity.test', 1, 'x', 'x', ?)`).bind(phone).run();
    expect(await json(await sendNew(phone))).toMatchObject({ sent: true });
    const code = texts.at(-1)!.code;
    expect(await json(await verifyNew(phone, code === "000000" ? "000001" : "000000"))).toMatchObject({ reason: "wrong" });
    expect(await json(await verifyNew(phone, code))).toMatchObject({ reason: "phone_conflict" });
    await age("sent_at", -61_000);
    const allowed = "01078787879";
    expect((await sendNew(allowed)).status).toBe(200);
    const setting = (value: string) => call("/api/admin/settings/profile.self_edit_phone_number", { method: "PUT", body: { value } });
    expect((await setting("off")).status).toBe(200);
    expect(await json(await verifyNew(allowed, texts.at(-1)!.code))).toMatchObject({ reason: "field_locked" });
    expect(await json(await sendNew(allowed))).toMatchObject({ reason: "field_locked" });
    expect(await json(await call("/api/me/profile"))).toMatchObject({ phoneNumber: "01099990000", phoneVerified: true });
    expect((await setting("on")).status).toBe(200);
  });

  test("the owner hears that an administrator took the verified number away, but not from where", async () => {
    mails.length = 0;
    await db.prepare(`INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt", "phoneNumber", "phoneNumberVerified") VALUES ('phone-owner', 'O', 'owner@activity.test', 1, 'x', 'x', '01033334444', 1)`).run();
    const put = (phoneNumber: string | null) => call("/api/admin/users/phone-owner/profile", { method: "PUT", body: { phoneNumber } });
    expect((await put("010-3333-4444")).status).toBe(200);
    expect(mails).toHaveLength(0);
    expect((await put(null)).status).toBe(200);
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ to: "owner@activity.test", subject: "2차 인증 수단이 삭제됐어요: 휴대폰 번호 010-****-4444 (문자 코드)" });
    expect(mails[0]!.text).toContain("관리자가 계정의 인증 수단을 삭제했어요.");
    expect(mails[0]!.text).not.toMatch(/IP:|기기:|3333/);
  });

  test("codes are throttled, expire, and five wrong tries use one up", async () => {
    await resetBudgets();
    await db.prepare("DELETE FROM phone_verifications WHERE user_id = ?").bind(adminId).run();
    expect((await call(`/api/admin/users/${adminId}/profile`, { method: "PUT", body: { phoneNumber: "01011112222" } })).status).toBe(200);
    texts.length = 0;
    expect((await send()).status).toBe(200);
    const soon = await send();
    expect(soon.status).toBe(429);
    expect((await json(soon)).reason).toBe("too_soon");

    await age("sent_at", -61_000);
    expect((await send()).status).toBe(200);
    let code = texts.at(-1)!.code;
    await age("expires_at", -1_000);
    expect((await json(await verify(code))).reason).toBe("expired");

    await age("sent_at", -61_000).catch(() => null);
    await db.prepare("DELETE FROM phone_verifications WHERE user_id = ?").bind(adminId).run();
    expect((await send()).status).toBe(200);
    code = texts.at(-1)!.code;
    const wrong = code === "111111" ? "222222" : "111111";
    for (let i = 0; i < 4; i += 1) expect((await verify(wrong)).status).toBe(400);
    expect((await json(await verify(wrong))).reason).toBe("too_many_attempts");
    expect((await verify(code)).status).toBe(429);
    expect(await json(await send())).toMatchObject({ code: "code_locked", retryAfterSeconds: 900 });
    await db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
    expect((await json(await verify(code))).reason).toBe("no_code");
  });

  test("an hour allows only a few codes, and a gateway failure leaves no code behind", async () => {
    await resetBudgets();
    await db.prepare("DELETE FROM phone_verifications WHERE user_id = ?").bind(adminId).run();
    smsFails = true;
    const failed = await send();
    expect(failed.status).toBe(502);
    expect((await db.prepare("SELECT COUNT(*) AS n FROM phone_verifications").first<{ n: number }>())!.n).toBe(0);
    smsFails = false;
    await resetBudgets();

    for (let i = 0; i < 5; i += 1) {
      await age("sent_at", -61_000).catch(() => null);
      expect((await send()).status).toBe(200);
    }
    await age("sent_at", -61_000);
    const capped = await send();
    expect(capped.status).toBe(429);
    expect((await json(capped)).reason).toBe("too_many");
  });

  test("the new-number SMS cap applies across accounts and across targets", async () => {
    await resetBudgets();
    const phone = "01012345555";
    // Each account has its own count for a destination; the shared ceiling is three accounts' worth.
    for (let i = 0; i < 16; i++) {
      const id = `phone-cap-${i}`;
      await db.prepare(`INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt)
        VALUES (?, 'Person', ?, 0, 'x', 'x')`).bind(id, `${id}@activity.test`).run();
      const result = await sendPhoneCode(env, id, { phone, session: id });
      if (i < 15) expect(result.ok).toBe(true);
      else expect(result).toMatchObject({ ok: false, reason: "too_many" });
    }
    // The refused send spent none of that account's own budgets.
    expect(await db.prepare("SELECT COUNT(*) AS n FROM fingerprint_lookup_limits WHERE budget_key LIKE '%:phone-cap-15'").first()).toEqual({ n: 0 });
    const id = "phone-cap-0";
    for (let i = 0; i < 5; i++) {
      await db.prepare("UPDATE phone_verifications SET sent_at = '2000-01-01T00:00:00.000Z' WHERE user_id = ?").bind(id).run();
      const result = await sendPhoneCode(env, id, { phone: `0101234000${i}`, session: id });
      if (i < 4) expect(result.ok).toBe(true);
      else expect(result).toMatchObject({ ok: false, reason: "too_many" });
    }
  });

  test("account, destination and service-wide daily caps stop delivery", async () => {
    const phone = "01012343333";
    await db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 0 WHERE id = ?').bind(phone, adminId).run();
    for (const [bucket, limit] of [["profile-phone-account-day:%", 15], ["profile-phone-destination-account-day:%", 15],
      ["profile-phone-destination-day:%", 45], ["profile-phone-global-day", 1000]] as const) {
      await resetBudgets();
      await db.prepare("DELETE FROM phone_verifications WHERE user_id = ?").bind(adminId).run();
      expect((await send()).status).toBe(200);
      await age("sent_at", -61_000);
      await db.prepare("UPDATE fingerprint_lookup_limits SET request_count = ? WHERE budget_key LIKE ?").bind(limit, bucket).run();
      const before = texts.length;
      const capped = await send();
      expect(capped.status).toBe(429);
      expect(await json(capped)).toMatchObject({ reason: "too_many", retryAfterSeconds: Number(capped.headers.get("Retry-After")) });
      expect(Number(capped.headers.get("Retry-After"))).toBeGreaterThan(0);
      expect(texts).toHaveLength(before);
    }
  });

  test("KoreaAI Tel checks the signed-in account's current challenge and exposes only the outcome", async () => {
    const kat = await katFixture();
    expect(await json(await kat.send({ userId: "other", phone: "01088889999" }))).toEqual({ sent: true, expiresInSeconds: 600 });
    expect(kat.requests[0]?.body).toMatchObject({ to: kat.phone, ttlSeconds: 600, channel: "sms" });
    expect(JSON.stringify(kat.requests)).not.toContain(adminId);
    const stored = await db.prepare("SELECT code_hash FROM phone_verifications WHERE user_id = ?").bind(adminId).first<string>("code_hash");
    expect(stored).toBe("kat:VE1");
    expect((await kat.send()).status).toBe(429);
    expect(kat.requests).toHaveLength(1);

    const wrong = await json(await kat.verify({ code: "000000", verificationId: "VEother", userId: "other" }));
    expect(wrong).toMatchObject({ reason: "wrong", attemptsLeft: 4 });
    expect(kat.requests.at(-1)).toEqual({ url: `${katUrl}/VE1/check`, body: { code: "000000" } });
    expect(await kat.verified()).toBe(0);
    expect(await json(await kat.verify({ code: kat.code }))).toEqual({ verified: true });
    expect(await kat.verified()).toBe(1);
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect(kat.requests).toHaveLength(3);
  });

  test("a provider cooldown preserves the previous challenge and provider errors fail closed", async () => {
    const kat = await katFixture();
    const previousTexts = texts.length;
    expect((await kat.send()).status).toBe(200);
    await age("sent_at", -61_000);
    kat.overrides.create = () => new Response(null, { status: 429, headers: { "Retry-After": "38" } });
    const limited = await kat.send();
    expect(limited.status).toBe(429);
    expect(await json(limited)).toMatchObject({ reason: "too_soon", retryAfterSeconds: 38 });
    kat.overrides.create = () => new Response(null, { status: 429 });
    const withoutDelay = await kat.send();
    expect(withoutDelay.status).toBe(429);
    expect(withoutDelay.headers.has("Retry-After")).toBeFalse();
    kat.overrides.check = async () => new Response(null, { status: 429, headers: { "Retry-After": "4" } });
    const throttled = await kat.verify({ code: kat.code });
    expect(throttled.status).toBe(429);
    expect(throttled.headers.get("Retry-After")).toBe("4");
    kat.overrides.check = async () => new Response(null, { status: 503 });
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("unavailable");
    expect(await db.prepare("SELECT attempts FROM phone_verifications WHERE user_id = ?").bind(adminId).first<number>("attempts")).toBe(0);
    expect(await db.prepare("SELECT 1 FROM code_verification_attempts").first()).toBeNull();
    expect(await kat.verified()).toBe(0);
    delete kat.overrides.check;
    expect(await json(await kat.verify({ code: kat.code }))).toEqual({ verified: true });
    expect(texts).toHaveLength(previousTexts);
  });

  test("concurrent sends create one provider challenge", async () => {
    const kat = await katFixture();
    const responses = await Promise.all([kat.send(), kat.send()]);
    expect(responses.map((response) => response.status).sort()).toEqual([200, 429]);
    expect(kat.requests).toHaveLength(1);
    expect(await json(await kat.verify({ code: kat.code }))).toEqual({ verified: true });
  });

  test("a number change during a provider check cannot verify the replacement number", async () => {
    const kat = await katFixture();
    expect((await kat.send()).status).toBe(200);
    kat.overrides.check = async (verificationId) => {
      await db.prepare('UPDATE "user" SET "phoneNumber" = ? WHERE id = ?').bind("01011223344", adminId).run();
      return Response.json({ verificationId, status: "verified", valid: true });
    };
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect(await kat.verified()).toBe(0);
    expect(kat.requests).toHaveLength(2);
  });

  test("an expired or exhausted provider challenge cannot be checked again or reset send limits", async () => {
    const kat = await katFixture();
    expect((await kat.send()).status).toBe(200);
    for (let left = 4; left > 0; left--) {
      expect(await json(await kat.verify({ code: "000000" }))).toMatchObject({ reason: "wrong", attemptsLeft: left });
    }
    expect((await json(await kat.verify({ code: "000000" }))).reason).toBe("too_many_attempts");
    expect((await kat.verify({ code: kat.code })).status).toBe(429);
    expect((await kat.send()).status).toBe(429);
    expect(kat.requests).toHaveLength(6);

    await age("sent_at", -61_000);
    expect((await kat.send()).status).toBe(429);
    await db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect((await kat.send()).status).toBe(200);
    await age("expires_at", -1_000);
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("expired");
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect((await kat.send()).status).toBe(429);
    expect(kat.requests).toHaveLength(7);
    expect(await kat.verified()).toBe(0);
  });

  test("a resend during a provider check supersedes the old proof", async () => {
    const kat = await katFixture();
    expect((await kat.send()).status).toBe(200);
    await age("sent_at", -61_000);
    kat.overrides.check = async (verificationId) => {
      expect((await kat.send()).status).toBe(200);
      return Response.json({ verificationId, status: "verified", valid: true });
    };
    expect((await json(await kat.verify({ code: kat.code }))).reason).toBe("no_code");
    expect(await kat.verified()).toBe(0);
    delete kat.overrides.check;
    expect(await json(await kat.verify({ code: kat.code }))).toEqual({ verified: true });
    expect(kat.requests.map((r) => r.url)).toEqual([katUrl, `${katUrl}/VE1/check`, katUrl, `${katUrl}/VE2/check`]);
  });

  test("a text message is never a way to sign in", async () => {
    for (const [method, path] of [["POST", "/api/auth/phone-number/send-otp"], ["POST", "/api/auth/phone-number/verify"], ["POST", "/api/auth/sign-in/phone-number"], ["POST", "/api/auth/phone-number/reset-password"]] as const) {
      expect((await call(path, { method, body: { phoneNumber: "01011112222", code: "123456" } })).status).toBe(404);
    }
    expect((await call("/api/auth/sign-up/email", { method: "POST", body: {
      name: "New", email: "new@activity.test", password: PASSWORD, phoneNumber: "01011112222", phoneNumberVerified: true,
    } })).status).toBe(404);
    jar.clear();
    expect((await call("/api/auth/phone-number/verify", { method: "POST", body: { phoneNumber: "01011112222", code: "123456" } })).status).toBe(404);
    expect((await send()).status).toBe(401);
    expect((await verify("123456")).status).toBe(401);
  });
});
