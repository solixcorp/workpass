import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { getOpaqueConfig, OpaqueClient, OpaqueID, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { satisfyPendingStepUpChallenges } from "../../src/security/step-up";
import { keptSessionCheck, KEPT_FOR_MS } from "../../src/security/device-check-history";
import { fallbackState, setManualFallback, usageCycle } from "../../src/security/device-check-usage";
import { fromWire, opaqueSignIn, toWire, type OpaqueSignInResult } from "../../web/src/lib/opaque";
import { mayOfferTrust } from "../../web/src/lib/trust-browser";
import type { DeviceProof } from "../../web/src/lib/fingerprint";
import { harness, ORIGIN } from "./hardening-harness";

/**
 * The device check around the Free plan's monthly allowance (docs/security/device-risk-and-trust.md, "When the
 * month's allowance is used up"). Every row of the table there has a test here. Sign-ins go through the page's own
 * OPAQUE client against the worker; Fingerprint's Server API is answered here.
 */
const CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const PASSWORD = "Fallback-7d9Kpw9zL2xQ";
const LIMIT = 5;
const OPEN_A = "0123456789abcdef0123456789abcdef";
const OPEN_B = "fedcba9876543210fedcba9876543210";

const h = harness({
  OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  FINGERPRINT_SERVER_API_KEY: "test", FINGERPRINT_PUBLIC_API_KEY: "public", FINGERPRINT_ENDPOINT: "https://fp.test",
  FINGERPRINT_MONTHLY_LIMIT: String(LIMIT), GEOIP_CHECK_IMPOSSIBLE_TRAVEL: "false",
});
const realFetch = globalThis.fetch;
const lookups: string[] = [];
let browser = h.browser();
let agent = CHROME;

const users: Record<string, string> = {};

async function createUser(email: string): Promise<string> {
  const created = await (await h.admin.call("/api/admin/users", { method: "POST", body: { email, name: email.split("@")[0], sendEmail: false } })).json() as any;
  const token = new URL(created.activation.activationUrl).hash.slice(1);
  const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const initial = await client.registerInit(PASSWORD);
  if (initial instanceof Error) throw initial;
  const person = h.browser();
  const start = await (await person.call("/api/activation/register/start", { method: "POST", body: { token, registrationRequest: toWire(initial.serialize()) } })).json() as any;
  const finish = await client.registerFinish(RegistrationResponse.deserialize(config, fromWire(start.registrationResponse)), start.serverIdentity, start.credentialIdentifier);
  if (finish instanceof Error) throw finish;
  expect((await person.call("/api/activation/register/finish", { method: "POST", body: { token, record: toWire(finish.record.serialize()) } })).status).toBe(200);
  const row = await h.db.prepare('SELECT id FROM "user" WHERE email = ?').bind(email).first<{ id: string }>();
  return row!.id;
}

/** A sign-in from a fresh browser, with what the page would send about the device. */
async function signIn(email: string, proof: DeviceProof | null | undefined): Promise<OpaqueSignInResult> {
  browser = h.browser();
  return opaqueSignIn(email, PASSWORD, { send: (request) => request(new AbortController().signal), deviceProof: async () => proof ?? null });
}

const lastCheck = (userId: string) => h.db.prepare("SELECT * FROM device_check_signals WHERE user_id = ? ORDER BY checked_at DESC, rowid DESC LIMIT 1").bind(userId).first<Record<string, unknown>>();
const counted = async () => (await h.db.prepare("SELECT identifications FROM device_check_months WHERE cycle = ?").bind(usageCycle(h.env).cycle).first<{ identifications: number }>())?.identifications ?? 0;
const setCount = (value: number) => h.db.prepare(`INSERT INTO device_check_months (cycle, identifications) VALUES (?, ?)
  ON CONFLICT(cycle) DO UPDATE SET identifications = excluded.identifications, fallback_at = NULL, fallback_by = NULL`).bind(usageCycle(h.env).cycle, value).run();

beforeAll(async () => {
  await h.setup("fallbackadmin");
  // The administrator signed in without a device check; from here on a device verdict can refuse.
  (h.env as unknown as Record<string, string>).FINGERPRINT_BLOCK_SIGN_IN = "true";
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    if (url.startsWith("https://api.fpjs.io/")) {
      const id = decodeURIComponent(url.split("/").at(-1)!);
      lookups.push(id);
      return Response.json({ event_id: id, timestamp: Date.now(), url: `${ORIGIN}/login`, identification: { visitor_id: "visitor-same", confidence: { score: 0.99 } }, vpn: false, tampering: false });
    }
    if (!url.startsWith("/")) return realFetch(input, init);
    return browser.call(url, { method: init.method, ...(init.body ? { body: JSON.parse(String(init.body)) } : {}), headers: { "User-Agent": agent } });
  }) as typeof fetch;
  users.plain = await createUser("plain@fallback.test");
  users.factor = await createUser("factor@fallback.test");
  // A second factor the step-up can ask for.
  await h.db.prepare('UPDATE "user" SET twoFactorEnabled = 1 WHERE id = ?').bind(users.factor).run();
  await h.db.prepare(`INSERT INTO "twoFactor" (id, secret, backupCodes, userId, verified) VALUES ('tf', 'x', '[]', ?, 1)`).bind(users.factor).run().catch(async () => {
    await h.db.prepare(`INSERT INTO "twoFactor" (id, secret, backupCodes, userId) VALUES ('tf', 'x', '[]', ?)`).bind(users.factor).run();
  });
});
afterAll(() => { globalThis.fetch = realFetch; });
// Every sign-in here counts against the password tries and lookup budgets; each test starts with them unused.
beforeEach(async () => { agent = CHROME; lookups.length = 0; await setCount(0); await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); });

describe("a month with allowance left", () => {
  test("a verified event signs in, is counted once and is linked to the sign-in", async () => {
    expect((await signIn("plain@fallback.test", { event_id: "month:1" })).status).toBe("ok");
    expect(await counted()).toBe(1);
    const check = await lastCheck(users.plain!);
    expect(check).toMatchObject({ source: "fingerprint", action: "login.password", completed: 1, open_digest: null });
    expect(check!.login_id).toBeString();
    expect(check!.visitor_digest).toBeString();
  });

  test("the same event id twice is refused, and counted once", async () => {
    expect((await signIn("plain@fallback.test", { event_id: "month:2" })).status).toBe("ok");
    expect((await signIn("plain@fallback.test", { event_id: "month:2" })).status).toBe("denied");
    expect(await counted()).toBe(1);
  });

  test("a wrong password asks for no identification", async () => {
    browser = h.browser();
    let asked = 0;
    const result = await opaqueSignIn("plain@fallback.test", "Wrong-7d9Kpw9zL2xQ", { send: (request) => request(new AbortController().signal), deviceProof: async () => { asked += 1; return { event_id: "month:wrong" }; } });
    expect(result.status).toBe("invalid_credentials");
    expect(asked).toBe(0);
    expect(lookups).toEqual([]);
  });

  test("a client that claims the fallback while the server says no gets today's no-result rule", async () => {
    expect((await signIn("plain@fallback.test", { browser_id: OPEN_A })).status).toBe("denied");
    const config = await (await browser.call("/api/config/login")).json() as { fingerprint: { fallback?: boolean } };
    expect(config.fingerprint.fallback).toBeUndefined();
  });

  test("a browser's report that Fingerprint refused is a hint: counted, never the fallback", async () => {
    const report = (code: string) => browser.call("/api/config/login/device-check-refused", { method: "POST", body: { code } });
    expect((await report("subscription_not_active")).status).toBe(204);
    expect((await report("made_up")).status).toBe(400);
    const row = await h.db.prepare("SELECT refused_quota, hint_notified_at FROM device_check_months WHERE cycle = ?").bind(usageCycle(h.env).cycle).first<{ refused_quota: number; hint_notified_at: string | null }>();
    expect(row!.refused_quota).toBe(1);
    expect(row!.hint_notified_at).toBeString();
    expect((await fallbackState(h.env)).active).toBeFalse();
    expect((await signIn("plain@fallback.test", { browser_id: OPEN_A })).status).toBe("denied");
  });

  test("the administrators are told once at 80% and once at 100%", async () => {
    await h.db.prepare("DELETE FROM user_notifications WHERE kind = 'device_check_quota'").run();
    await h.db.prepare("UPDATE device_check_months SET warned_80_at = NULL, warned_100_at = NULL WHERE cycle = ?").bind(usageCycle(h.env).cycle).run();
    await setCount(LIMIT * 0.8 - 1);
    expect((await signIn("plain@fallback.test", { event_id: "warn:1" })).status).toBe("ok");
    const titles = async () => (await h.db.prepare("SELECT title FROM user_notifications WHERE kind = 'device_check_quota' AND user_id = ?").bind(h.adminId()).all<{ title: string }>()).results.map((row) => row.title);
    expect(await titles()).toEqual(["이번 달 기기 확인을 80% 썼어요"]);
    await setCount(LIMIT - 1);
    expect((await signIn("plain@fallback.test", { event_id: "warn:2" })).status).toBe("ok");
    expect(await titles()).toEqual(["이번 달 기기 확인을 80% 썼어요", "이번 달 기기 확인 한도를 다 썼어요"]);
    await setCount(LIMIT);
  });
});

describe("the month's allowance used up", () => {
  beforeEach(async () => { await setCount(LIMIT); });

  test("the server says so in the login configuration", async () => {
    browser = h.browser();
    const config = await (await browser.call("/api/config/login")).json() as { fingerprint: { fallback?: boolean } };
    expect(config.fingerprint.fallback).toBeTrue();
  });

  test("without an open-source id, or with a malformed one, today's no-result rule applies", async () => {
    expect((await signIn("plain@fallback.test", null)).status).toBe("denied");
    expect((await signIn("plain@fallback.test", { browser_id: "not-an-id" })).status).toBe("denied");
    const reasons = (await h.db.prepare("SELECT reasons FROM fingerprint_risk_decisions ORDER BY occurred_at DESC, rowid DESC LIMIT 2").all<{ reasons: string }>()).results.map((row) => JSON.parse(row.reasons));
    expect(reasons).toEqual([["open_id_invalid"], ["open_id_missing"]]);
  });

  test("a new id is a device not seen before: without a second factor the person still signs in", async () => {
    await h.db.prepare("DELETE FROM device_check_signals WHERE user_id = ?").bind(users.plain).run();
    const result = await signIn("plain@fallback.test", { browser_id: OPEN_A });
    expect(result).toMatchObject({ status: "ok", stepUp: null });
    const check = await lastCheck(users.plain!);
    // The verdict is the device's ("ask for more"); the account has nothing more to ask, so it is complete.
    expect(check).toMatchObject({ source: "open_source", visitor_digest: null, completed: 1, reasons: '["untrusted_device"]', verdict: "step_up" });
    expect(check!.open_digest).toBeString();
    // Never mixed with Fingerprint's digests, never a trusted device.
    const login = await h.db.prepare("SELECT visitor_digest FROM login_history WHERE id = ?").bind(check!.login_id).first<{ visitor_digest: string | null }>();
    expect(login!.visitor_digest).toBeNull();
    expect(await h.db.prepare("SELECT 1 FROM trusted_devices WHERE visitor_digest = ?").bind(check!.open_digest).first()).toBeNull();
    expect(await h.db.prepare("SELECT 1 FROM auth_device_observations WHERE visitor_digest = ?").bind(check!.open_digest).first()).toBeNull();
    expect(lookups).toEqual([]);
  });

  test("the same id again is a known device", async () => {
    expect((await signIn("plain@fallback.test", { browser_id: OPEN_A })).status).toBe("ok");
    expect(await lastCheck(users.plain!)).toMatchObject({ reasons: "[]", verdict: "allow" });
  });

  test("account A's id is new for account B: who has a second factor is asked for it", async () => {
    const result = await signIn("factor@fallback.test", { browser_id: OPEN_A });
    expect(result.status).toBe("ok");
    expect(result.status === "ok" && result.stepUp?.required).toBeTrue();
    const check = await lastCheck(users.factor!);
    expect(check).toMatchObject({ reasons: '["untrusted_device"]', verdict: "step_up", completed: 0 });
    // Known for B only once B's sign-in is complete, with the second factor through.
    expect((await signIn("factor@fallback.test", { browser_id: OPEN_A })).status === "ok").toBeTrue();
    expect(await lastCheck(users.factor!)).toMatchObject({ reasons: '["untrusted_device"]' });
    await satisfyPendingStepUpChallenges(h.env, users.factor!, browser.token());
    // Now a known device: the device check asks for nothing (the account's own MFA rule may still ask).
    expect((await signIn("factor@fallback.test", { browser_id: OPEN_A })).status).toBe("ok");
    expect(await lastCheck(users.factor!)).toMatchObject({ reasons: "[]", verdict: "allow" });
  });

  test("an event the page still sends is verified as before", async () => {
    expect((await signIn("plain@fallback.test", { event_id: "late:1" })).status).toBe("ok");
    expect(await lastCheck(users.plain!)).toMatchObject({ source: "fingerprint" });
  });

  test("nothing in the fallback can be trusted or stand for a verified device", async () => {
    expect((await signIn("plain@fallback.test", { browser_id: OPEN_B })).status).toBe("ok");
    expect(await keptSessionCheck(h.env, { sessionToken: browser.token(), userId: users.plain!, request: new Request(ORIGIN, { headers: { "User-Agent": CHROME } }) })).toBeNull();
    expect(mayOfferTrust({ reasons: ["untrusted_device"], fingerprint: { publicKey: "public", region: "us", endpoint: "https://fp.test", fallback: true }, passwordHeld: true, administrator: false })).toBeFalse();
  });

  test("an administrator's switch counts for the rest of the month only, and a new month ends both", async () => {
    await setCount(1);
    expect((await fallbackState(h.env)).active).toBeFalse();
    await setManualFallback(h.env, true, h.adminId());
    expect(await fallbackState(h.env)).toEqual({ active: true, reason: "manual" });
    const next = new Date(usageCycle(h.env).endsAt.getTime() + 1000);
    expect((await fallbackState(h.env, next)).active).toBeFalse();
    await setCount(LIMIT);
    expect((await fallbackState(h.env, next)).active).toBeFalse();
    expect(await fallbackState(h.env)).toEqual({ active: true, reason: "limit" });
  });

  test("the switch is the full administrator's, and audited", async () => {
    const response = await h.admin.call("/api/admin/usage/device-checks/fallback", { method: "PUT", body: { on: true } });
    expect(response.status).toBe(200);
    const audit = await h.db.prepare("SELECT outcome FROM audit_events WHERE event_type = 'admin.setting.device_check_fallback' ORDER BY occurred_at DESC LIMIT 1").first<{ outcome: string }>();
    expect(audit!.outcome).toBe("success");
    await setCount(1);
    expect((await signIn("plain@fallback.test", { event_id: "switch:1" })).status).toBe("ok");
    expect((await browser.call("/api/admin/usage/device-checks/fallback", { method: "PUT", body: { on: false } })).status).toBe(403);
    await setCount(LIMIT);
    const usage = await (await h.admin.call("/api/admin/usage/device-checks")).json() as { configured: boolean; used: number; limit: number; fallback: { active: boolean } };
    expect(usage).toMatchObject({ configured: true, used: LIMIT, limit: LIMIT, fallback: { active: true } });
  });
});

describe("one identification for the sign-in and the step right after it", () => {
  test("the sign-in's verified result serves this session, this browser, for ten minutes only", async () => {
    expect((await signIn("plain@fallback.test", { event_id: "kept:1" })).status).toBe("ok");
    const token = browser.token();
    const here = (ua = CHROME) => new Request(ORIGIN, { headers: { "User-Agent": ua } });
    const kept = await keptSessionCheck(h.env, { sessionToken: token, userId: users.plain!, request: here() });
    expect(kept?.visitorDigest).toBeString();
    expect(await keptSessionCheck(h.env, { sessionToken: token, userId: users.plain!, request: here("Mozilla/5.0 (Windows NT 10.0) Firefox/140.0") })).toBeNull();
    expect(await keptSessionCheck(h.env, { sessionToken: token, userId: users.factor!, request: here() })).toBeNull();
    expect(await keptSessionCheck(h.env, { sessionToken: "another-session", userId: users.plain!, request: here() })).toBeNull();
    await h.db.prepare("UPDATE device_check_signals SET checked_at = ? WHERE id = ?").bind(new Date(Date.now() - KEPT_FOR_MS - 1000).toISOString(), kept!.id).run();
    expect(await keptSessionCheck(h.env, { sessionToken: token, userId: users.plain!, request: here() })).toBeNull();
  });

  test("trusting the browser right after the second factor needs no second identification", async () => {
    const result = await signIn("factor@fallback.test", { event_id: "trust:1" });
    expect(result.status === "ok" && result.stepUp?.required).toBeTrue();
    await satisfyPendingStepUpChallenges(h.env, users.factor!, browser.token());
    await h.passwordProof(browser.token(), users.factor!);
    lookups.length = 0;
    const trusted = await browser.call("/api/security/trusted-devices", { method: "POST", body: { label: "Mac" }, headers: { "User-Agent": CHROME } });
    expect(trusted.status).toBe(201);
    expect(lookups).toEqual([]);
    const signInDigest = (await lastCheck(users.factor!))!.visitor_digest;
    expect(await h.db.prepare("SELECT 1 FROM trusted_devices WHERE user_id = ? AND visitor_digest = ? AND revoked_at IS NULL").bind(users.factor, signInDigest).first()).not.toBeNull();
    // From another browser the kept result does not count: an event is asked for.
    const elsewhere = await browser.call("/api/security/trusted-devices", { method: "POST", body: { label: "Mac" }, headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0" } });
    expect(elsewhere.status).toBe(409);
    expect(await elsewhere.json()).toMatchObject({ code: "device_check_needed" });
  });
});

describe("a passkey sign-in in the fallback", () => {
  const { handleFingerprintRiskLogin } = require("../../src/security/risk-auth-middleware") as typeof import("../../src/security/risk-auth-middleware");
  /** Better Auth's answer to a passkey that verified: the session exists and its cookie is set. */
  function verifiedPasskey(userId: string) {
    const token = `passkey-${crypto.randomUUID()}`;
    return {
      token,
      auth: {
        handler: async () => {
          const now = new Date().toISOString();
          await h.db.prepare('INSERT INTO "session" (id, token, "userId", "expiresAt", "createdAt", "updatedAt") VALUES (?, ?, ?, ?, ?, ?)')
            .bind(crypto.randomUUID(), token, userId, new Date(Date.now() + 3_600_000).toISOString(), now, now).run();
          return Response.json({ token }, { headers: { "Set-Cookie": `better-auth.session_token=${token}.sig; Path=/; HttpOnly` } });
        },
      } as unknown as Parameters<typeof handleFingerprintRiskLogin>[2],
    };
  }
  const request = (fingerprint: unknown) => new Request(`${ORIGIN}/api/auth/passkey/verify-authentication`, {
    method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json", "User-Agent": CHROME },
    body: JSON.stringify({ response: {}, ...(fingerprint === undefined ? {} : { fingerprint }) }),
  });

  beforeEach(async () => { await setCount(LIMIT); });

  test("without the open-source id it is refused before the passkey is even checked", async () => {
    const { auth } = verifiedPasskey(users.plain!);
    let checked = false;
    const watched = { handler: async (...args: unknown[]) => { checked = true; return (auth as { handler: (...a: unknown[]) => Promise<Response> }).handler(...args); } } as unknown as typeof auth;
    expect((await handleFingerprintRiskLogin(request(undefined), h.env, watched, "authentication.passkey.login")).status).toBe(403);
    expect((await handleFingerprintRiskLogin(request({ browser_id: "x" }), h.env, watched, "authentication.passkey.login")).status).toBe(403);
    expect(checked).toBeFalse();
  });

  test("with it the verdict comes from the id and is kept apart from Fingerprint's", async () => {
    await h.db.prepare("DELETE FROM device_check_signals WHERE user_id = ?").bind(users.plain).run();
    const { auth } = verifiedPasskey(users.plain!);
    const response = await handleFingerprintRiskLogin(request({ browser_id: OPEN_B }), h.env, auth, "authentication.passkey.login");
    expect(response.status).toBe(200);
    expect(await lastCheck(users.plain!)).toMatchObject({ source: "open_source", action: "login.passkey", visitor_digest: null, reasons: '["untrusted_device"]' });
  });
});

describe("the administrator's view of one sign-in's device", () => {
  test("all stored signals, the verdict and this device's history, for the roles that read sign-in history", async () => {
    await setCount(0);
    expect((await signIn("factor@fallback.test", { event_id: "view:0" })).status).toBe("ok");
    expect((await signIn("plain@fallback.test", { event_id: "view:1" })).status).toBe("ok");
    const check = (await lastCheck(users.plain!))!;
    const path = `/api/admin/users/${users.plain}/sign-ins/${check.login_id}/device-signals`;
    const answer = await (await h.admin.call(path)).json() as any;
    expect(answer).toMatchObject({
      plan: "free",
      check: { source: "fingerprint", action: "login.password", confidence: 0.99, vpn: { detected: false }, tampering: { detected: false },
        proxy: { detected: null }, bot: null, incognito: null, developerTools: null },
      device: { otherAccounts: [{ id: users.factor }], otherAccountsHidden: 0 },
    });
    expect(answer.device.signIns).toBeGreaterThanOrEqual(1);
    // Another person's sign-in under this one's id is not found; neither is an unknown one.
    expect((await h.admin.call(`/api/admin/users/${users.factor}/sign-ins/${check.login_id}/device-signals`)).status).toBe(404);
    // A person who is no administrator reads nothing.
    expect((await browser.call(path)).status).toBe(403);
  });
});
