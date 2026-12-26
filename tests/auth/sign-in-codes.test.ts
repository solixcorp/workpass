/**
 * Signing in with a code instead of a password (off unless an administrator turns it on), and the
 * password together with the authenticator app where the password alone is refused.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, RegistrationRequest, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { cleanupLoginCodes, LOGIN_CODE_TRIES, LOGIN_CODES_PER_HOUR } from "../../src/auth/login-codes";
import { evaluateOpaqueLoginGate } from "../../src/auth/opaque-login";
import { opaqueConfig, opaqueServer } from "../../src/auth/opaque";
import { PASSWORD_TRY_LIMIT, storeCredentialRecord } from "../../src/auth/opaque-routes";
import { harness, hotp, ORIGIN, PASSWORD } from "../security/hardening-harness";
import { symmetricEncrypt } from "better-auth/crypto";
import { createAuth } from "../../src/auth/config";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { gateAppOpening } from "../../src/access/app-opening";
import { workpassClientId, workpassRedirectUri } from "../../src/auth/workpass";
import { appMfaChallenge, usableSecondFactors } from "../../src/security/step-up";
import { stepUpUiFor } from "../../src/security/step-up-ui";
import { generatePKCEPair } from "../oidc/oidc-crypto";
import { signIn } from "../security/opaque-client";
import { signedBrowserDigest } from "../../src/security/browser-device";

const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(5)));
const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", MFA_SMS_WEBHOOK_URL: "https://otp.test/sms", OPAQUE_MASTER_KEY: key });
const env = h.env as any;
// Everyone here shares one address, and its record would close the door after three wrong codes.
env.PRE_AUTH_IP_REPUTATION_THRESHOLD = "-1000";
const ADMIN = "codeadmin@harden.test";
const MEMBER = "member@harden.test";
const PLAIN = "plain@harden.test";
const NOBODY = "nobody@harden.test";
const SECRET = "0123456789abcdefghijklmnopqrstuv";
const realFetch = globalThis.fetch;
let sent: Array<{ via: string; to?: string; otp?: string; code?: string }> = [];
let memberId = "";
let plainId = "";

const step = (offset = 0) => hotp(new TextEncoder().encode(SECRET), Math.floor(Date.now() / 30_000) + offset);
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

async function createUser(email: string): Promise<string> {
  const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email, name: "Person", password: PASSWORD, role: "user", data: { username: email.split("@")[0] } } });
  expect(created.status).toBe(200);
  return ((await created.json()) as any).user.id;
}

async function addApp(userId: string) {
  const { secretConfig } = await createAuth(env).$context;
  await h.db.prepare('INSERT INTO "twoFactor" (id, secret, "backupCodes", "userId", verified) VALUES (?, ?, ?, ?, 1)')
    .bind(crypto.randomUUID(), await symmetricEncrypt({ key: secretConfig, data: SECRET }), "x", userId).run();
  await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(userId).run();
}

async function addPassword(userId: string, email: string) {
  const { server } = await opaqueServer(env);
  const client = new OpaqueClient(getOpaqueConfig(OpaqueID.OPAQUE_P256), ScryptMemHardFn);
  const request = await client.registerInit(PASSWORD); if (request instanceof Error) throw request;
  const response = await server.registerInit(RegistrationRequest.deserialize(opaqueConfig(), request.serialize()), email);
  if (response instanceof Error) throw response;
  const done = await client.registerFinish(response, ORIGIN, email); if (done instanceof Error) throw done;
  await storeCredentialRecord(env, userId, email, Uint8Array.from(done.record.serialize()));
}

beforeAll(async () => {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (!url.startsWith("https://otp.test/")) return realFetch(input, init);
    sent.push({ via: url.slice(17), ...JSON.parse(String(init?.body)) });
    return new Response(null, { status: 204 });
  }) as typeof fetch;
  await h.setup("codeadmin");
  memberId = await createUser(MEMBER);
  plainId = await createUser(PLAIN);
  await h.db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1 WHERE id = ?').bind("01012345678", plainId).run();
  await h.db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1 WHERE id = ?').bind("+12025550135", memberId).run();
  await addApp(memberId);
  await addPassword(memberId, MEMBER);
  await addPassword(plainId, PLAIN);
});
afterAll(() => { globalThis.fetch = realFetch; });
beforeEach(async () => {
  sent = [];
  env.LOGIN_ALLOW_EMAIL_CODE = "on";
  env.LOGIN_ALLOW_SMS_CODE = "on";
  await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
  await h.db.prepare("DELETE FROM code_verification_attempts").run();
  await h.db.prepare("DELETE FROM app_opening_totp_uses").run();
});

type Browser = ReturnType<typeof h.browser>;
const post = (b: Browser, path: string, body: unknown, ip = "198.51.100.1", origin?: string) =>
  b.call(path, { method: "POST", body, headers: { "cf-connecting-ip": ip }, ...(origin ? { origin } : {}) });
async function identify(b: Browser, identifier: string) {
  const first = await (await post(b, "/idp/idx/introspect", {})).json() as any;
  return await (await post(b, "/idp/idx/identify", { identifier, stateHandle: first.stateHandle })).json() as any;
}
const icons = (body: any) => body.remediation.value[0].ui.options.map((option: any) => option.icon);
async function askCode(b: Browser, identifier: string, to: Record<string, unknown> = { channel: "email" }) {
  const { stateHandle } = await identify(b, identifier);
  const response = await post(b, "/idp/idx/code/send", { stateHandle, ...to });
  await settle();
  return { status: response.status, body: await response.json() as any };
}
const enter = (b: Browser, asked: { body: any }, code: string, extra = {}) => post(b, "/idp/idx/code/verify", { stateHandle: asked.body.stateHandle, code, ...extra });
const signedIn = async (b: Browser) => (await (await b.call("/api/auth/get-session")).json() as any)?.user?.email ?? null;
const other = (code: string) => code === "000000" ? "000001" : "000000";

describe("signing in with a code", () => {
  test("is off by default, follows the setting, and never outlives a policy without passwords", async () => {
    const b = h.browser();
    env.LOGIN_ALLOW_EMAIL_CODE = env.LOGIN_ALLOW_SMS_CODE = undefined;
    const off = await identify(b, PLAIN);
    expect(off.remediation.value[0].ui.action).toBe("opaque-password");
    expect((await post(b, "/idp/idx/code/send", { stateHandle: off.stateHandle, channel: "email" })).status).toBe(400);
    env.LOGIN_ALLOW_EMAIL_CODE = "on";
    expect(icons(await identify(b, PLAIN))).toEqual(["password", "email"]);
    env.LOGIN_ALLOW_SMS_CODE = "on";
    expect(icons(await identify(b, PLAIN))).toEqual(["password", "sms", "email"]);

    const { workpassClientId } = await import("../../src/auth/workpass");
    const subject = `oidc:${await workpassClientId(env)}`;
    await h.db.prepare("INSERT INTO app_access_policies (subject, allowed_methods, bypass_window_seconds, enforcement_mode, require_mfa, updated_by, updated_at) VALUES (?, 'passkey', 0, 'enforce', 0, 'x', 'x')").bind(subject).run();
    const strict = await identify(b, PLAIN);
    expect(JSON.stringify(strict)).not.toMatch(/autSms|autEmail/);
    expect((await post(b, "/idp/idx/code/send", { stateHandle: strict.stateHandle, channel: "email" })).status).toBe(400);
    await h.db.prepare("DELETE FROM app_access_policies WHERE subject = ?").bind(subject).run();
    expect(sent).toEqual([]);
  });

  test("a code login on Android persists both cookies to the cap while D1 enforces idle expiry", async () => {
    const phone = h.browser();
    const asked = await askCode(phone, PLAIN);
    const result = await phone.call("/idp/idx/code/verify", {
      method: "POST", headers: { "User-Agent": "Mozilla/5.0 (Linux; Android 15) Chrome/134.0.0.0 Mobile Safari/537.36" },
      body: { stateHandle: asked.body.stateHandle, code: sent[0]!.otp, rememberMe: true },
    });
    expect(result.status).toBe(200);
    const ages = result.headers.getSetCookie().filter(line => /^better-auth\.(session_token|dont_remember)=/.test(line))
      .map(line => Number(/; Max-Age=(\d+)/i.exec(line)?.[1]));
    expect(ages).toHaveLength(2);
    expect(ages[0]).toBe(ages[1]);
    expect(ages[0]).toBeGreaterThan(14 * 86_400 - 10);
    expect(ages[0]).toBeLessThanOrEqual(14 * 86_400);
    const token = phone.token();
    const stored = () => h.db.prepare('SELECT "createdAt", "expiresAt" FROM "session" WHERE token = ?').bind(token).first<{ createdAt: string; expiresAt: string }>();
    const issued = (await stored())!;
    const deadline = Date.parse(issued.expiresAt);
    expect(deadline - Date.parse(issued.createdAt)).toBe(3 * 86_400_000);
    try {
      setSystemTime(new Date(deadline - 1_000));
      expect(await signedIn(phone)).toBe(PLAIN);
      expect(await stored()).toEqual(issued);
      setSystemTime(new Date(deadline + 1_000));
      expect(await signedIn(phone)).toBeNull();
    } finally {
      setSystemTime();
    }
  });

  test("a later email code sign-in on a trusted browser gets the existing trusted deadline", async () => {
    const browser = h.browser();
    const first = await askCode(browser, PLAIN);
    expect((await enter(browser, first, sent.at(-1)!.otp!)).status).toBe(200);
    const cookie = `workpass-browser=${browser.jar.get("workpass-browser")}`;
    const digest = await signedBrowserDigest(env, plainId, new Request(ORIGIN, { headers: { cookie } }));
    expect(digest).toBeString();
    const now = new Date();
    const until = new Date(now.getTime() + 20 * 86_400_000).toISOString();
    await h.db.prepare(`INSERT INTO trusted_devices (id,user_id,visitor_digest,label,created_at,last_seen_at,expires_at,browser_digest,mfa_verified)
      VALUES ('code-browser', ?, 'code', 'Browser', ?, ?, ?, ?, 0)`).bind(plainId, now.toISOString(), now.toISOString(), until, digest).run();
    try {
      const second = await askCode(browser, PLAIN);
      const issued = await enter(browser, second, sent.at(-1)!.otp!);
      expect(issued.status).toBe(200);
      const sessionCookie = issued.headers.getSetCookie().find(line => line.startsWith('better-auth.session_token='));
      expect(Math.abs(Number(/Max-Age=(\d+)/i.exec(sessionCookie ?? '')?.[1]) * 1000 - (Date.parse(until) - Date.now()))).toBeLessThan(1500);
      expect(await (await browser.call("/api/auth/get-session")).json()).toMatchObject({ session: { expiresAt: until } });
    } finally {
      await h.db.prepare("DELETE FROM trusted_devices WHERE id = 'code-browser'").run();
    }
  });

  test("choosing a method sends nothing; asking does, and the code signs in once", async () => {
    const b = h.browser();
    const list = await identify(b, PLAIN);
    const option = list.remediation.value[0].ui.options.find((entry: any) => entry.icon === "email");
    const chosen = await (await post(b, "/idp/idx/challenge", { stateHandle: list.stateHandle, authenticator: { id: option.id } })).json() as any;
    expect(chosen.remediation.value[0].ui.action).toBe("send-code");
    await settle();
    expect(sent).toEqual([]);

    const asked = await askCode(b, PLAIN);
    expect(sent.map(({ via, to }) => [via, to])).toEqual([["mail", PLAIN]]);
    const code = sent[0]!.otp!;
    expect(code).toMatch(/^\d{6}$/);
    expect((await h.db.prepare("SELECT code_hash AS hash FROM login_codes").first<{ hash: string }>())!.hash).not.toContain(code);
    expect((await enter(b, asked, other(code))).status).toBe(400);
    expect(await signedIn(b)).toBeNull();
    expect((await enter(b, asked, code)).status).toBe(200);
    expect(await signedIn(b)).toBe(PLAIN);
    expect((await enter(h.browser(), asked, code)).status).toBe(400);
    const login = await h.db.prepare("SELECT method FROM login_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 1").bind(plainId).first<{ method: string }>();
    expect(login!.method).toBe("email");
  });

  test("only the right last four digits go on, and an address without an account is told the same", async () => {
    const wrong = await askCode(h.browser(), PLAIN, { channel: "sms", last4: "0000" });
    const unknown = await askCode(h.browser(), NOBODY, { channel: "sms", last4: "5678" });
    expect(sent).toEqual([]);
    expect([wrong.status, wrong.body.code]).toEqual([400, "last4_mismatch"]);
    expect(unknown).toEqual(wrong);
    const b = h.browser();
    const right = await askCode(b, PLAIN, { channel: "sms", last4: "5678" });
    expect(right.status).toBe(200);
    expect(sent.map((one) => one.via)).toEqual(["sms"]);
    expect(JSON.stringify(right.body)).not.toMatch(/5678|0101234/);
    // "Send again" goes to the same place without asking for the digits again.
    const again = await post(b, "/idp/idx/code/send", { stateHandle: right.body.stateHandle });
    await settle();
    expect([again.status, sent.length]).toEqual([200, 2]);
    expect((await enter(b, { body: await again.json() }, sent[1]!.code ?? sent[1]!.otp!)).status).toBe(200);
  });

  test("the third miss starts the sign-in over, for a known and an unknown address alike", async () => {
    const run = async (email: string) => {
      const b = h.browser();
      const { stateHandle } = await identify(b, email);
      const out: unknown[] = [];
      for (const last4 of ["0001", "0002", "0003", "5678"]) {
        const answer = await post(b, "/idp/idx/code/send", { stateHandle, channel: "sms", last4 });
        out.push([answer.status, ((await answer.json()) as { code?: string }).code]);
      }
      await settle();
      return out;
    };
    const known = await run(PLAIN);
    expect(known).toEqual([[400, "last4_mismatch"], [400, "last4_mismatch"], [401, "too_many_misses"], [401, "too_many_misses"]]);
    expect(await run(NOBODY)).toEqual(known);
    expect(sent).toEqual([]);
  });

  test("known and unknown addresses get the same answers all the way, limits included", async () => {
    const answers = async (email: string) => {
      await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
      const out: unknown[] = [];
      const b = h.browser();
      for (let i = 0; i <= LOGIN_CODES_PER_HOUR; i += 1) {
        const asked = await askCode(b, email);
        out.push(asked.status, asked.body.remediation?.value[0].ui ?? asked.body);
        if (i === 0) {
          for (let n = 0; n < LOGIN_CODE_TRIES; n += 1) {
            const no = await enter(b, asked, sent[0] ? other(sent[0].otp!) : "123456");
            expect(no.status).toBe(n === LOGIN_CODE_TRIES - 1 ? 429 : 400);
            out.push(no.status, await no.json());
          }
          const blocked = await askCode(h.browser(), email.toUpperCase(), { channel: "sms", last4: "0000" });
          expect(blocked.status).toBe(429);
          expect(blocked.body.code).toBe("code_locked");
          await h.db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
        }
      }
      return out;
    };
    const known = await answers(PLAIN);
    const count = sent.length;
    expect(count).toBe(LOGIN_CODES_PER_HOUR);
    expect(known).toEqual(await answers(NOBODY));
    expect(sent.length).toBe(count);
    expect(known.at(-2)).toBe(429);
  });

  test("a code dies after five wrong tries, with its time, and with the account", async () => {
    const b = h.browser();
    const tired = await askCode(b, PLAIN);
    for (let i = 0; i < LOGIN_CODE_TRIES; i += 1) await enter(b, tired, other(sent[0]!.otp!));
    expect((await enter(b, tired, sent[0]!.otp!)).status).toBe(429);
    expect((await askCode(b, PLAIN)).status).toBe(429);
    await h.db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
    expect((await enter(b, tired, sent[0]!.otp!)).status).toBe(400);
    const late = await askCode(b, PLAIN);
    await h.db.prepare("UPDATE login_codes SET expires_at = ?").bind(new Date(Date.now() - 1000).toISOString()).run();
    expect((await enter(b, late, sent[1]!.otp!)).status).toBe(400);
    const banned = await askCode(b, PLAIN);
    await h.db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind(plainId).run();
    expect((await enter(b, banned, sent[2]!.otp!)).status).toBe(400);
    await askCode(b, PLAIN);
    expect(sent.length).toBe(3);
    await h.db.prepare('UPDATE "user" SET banned = 0 WHERE id = ?').bind(plainId).run();
    expect(await signedIn(b)).toBeNull();
    await h.db.prepare("UPDATE login_codes SET expires_at = '2020'").run();
    await cleanupLoginCodes(env, new Date());
    expect(await h.db.prepare("SELECT 1 AS n FROM login_codes").first()).toBeNull();
  });

  test("the failure count follows the address across sessions, resends and channels", async () => {
    const b = h.browser();
    const email = await askCode(b, PLAIN);
    for (let i = 0; i < 3; i++) expect((await enter(b, email, other(sent[0]!.otp!))).status).toBe(400);
    const second = h.browser();
    const text = await askCode(second, PLAIN.toUpperCase(), { channel: "sms", last4: "5678" });
    const code = sent[1]!.code ?? sent[1]!.otp!;
    expect((await enter(second, text, other(code))).status).toBe(400);
    const locked = await enter(second, text, other(code));
    expect(locked.status).toBe(429);
    expect(locked.headers.get("Retry-After")).toBe("900");
    expect((await enter(b, email, sent[0]!.otp!)).status).toBe(429);
    expect((await post(b, "/idp/idx/code/send", { stateHandle: email.body.stateHandle })).status).toBe(429);
    expect(sent).toHaveLength(2);
    expect((await askCode(b, MEMBER)).status).toBe(200);
    expect(await signedIn(b)).toBeNull();
  });

  test("another site cannot sign a browser in, and turning the setting off stops a code on its way", async () => {
    const b = h.browser();
    const asked = await askCode(b, PLAIN);
    expect((await post(b, "/idp/idx/code/verify", { stateHandle: asked.body.stateHandle, code: sent[0]!.otp }, undefined, "https://evil.example")).status).toBe(403);
    env.LOGIN_ALLOW_EMAIL_CODE = "off";
    expect((await enter(b, asked, sent[0]!.otp!)).status).toBe(400);
    expect(await signedIn(b)).toBeNull();
  });

  test("an administrator without another factor is refused after the right code, and only then", async () => {
    const b = h.browser();
    const asked = await askCode(b, ADMIN);
    expect((await enter(b, asked, other(sent[0]!.otp!))).status).toBe(400);
    const no = await enter(b, asked, sent[0]!.otp!);
    expect([no.status, ((await no.json()) as any).code]).toEqual([403, "code_not_enough"]);
    expect(await signedIn(b)).toBeNull();
  });

  test("whoever has an authenticator app owes it, and another code does not count", async () => {
    const b = h.browser();
    const asked = await askCode(b, MEMBER);
    const answer = await (await enter(b, asked, sent[0]!.otp!)).json() as any;
    const methods = answer.stepUpChallenge.ui.methods.map((method: any) => method.key);
    expect(methods).toEqual(["totp", "backup_code"]);
    const token = b.token();
    expect(JSON.stringify(await stepUpUiFor(env, memberId, ["sms"], [], { phoneHintForSession: token }))).not.toContain("•");
    expect(await usableSecondFactors(env, memberId)).toContain("otp");
    expect(await usableSecondFactors(env, memberId, token)).not.toContain("otp");
    const second = await post(b, "/api/auth/two-factor/send-otp", { channel: "email", confirm: MEMBER });
    expect([second.status, ((await second.json()) as any).code]).toEqual([403, "same_factor"]);
    for (const method of ["email", "sms", "otp"]) expect(await recordSessionMfaProof(env, token, memberId, method)).toBe(false);
    expect((await (await b.call("/api/security/step-up/challenge")).json() as any).required).toBe(true);
    expect((await post(b, "/api/auth/two-factor/verify-totp", { code: await step() })).status).toBe(200);
    expect((await (await b.call("/api/security/step-up/challenge")).json() as any).required).toBe(false);
  });
});

describe("the password together with the authenticator app", () => {
  const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
  const wire = (a: number[]) => btoa(String.fromCharCode(...a)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unwire = (s: string) => Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  let ip = 0;

  /** What the sign-in page learns: the start's own refusal, "wrong", or the finish. */
  async function login(b: Browser, username: string, password: string, authenticatorCode?: string): Promise<string | number> {
    const from = `203.0.113.${(ip += 1) % 250}`;
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(password); if (ke1 instanceof Error) throw ke1;
    const start = await post(b, "/api/opaque/auth/start", { username, ke1: wire(ke1.serialize()), ...(authenticatorCode === undefined ? {} : { authenticatorCode }) }, from);
    const s = await start.json() as any;
    if (start.status !== 200) return s.code ?? start.status;
    const done = await client.authFinish(KE2.deserialize(config, unwire(s.ke2)), s.serverIdentity, username);
    if (done instanceof Error) return "wrong";
    const finish = await post(b, "/api/opaque/auth/finish", { username, ke3: wire(done.ke3.serialize()), transcriptId: s.transcriptId }, from);
    const body = await finish.json() as any;
    return body.stepUpChallenge ? "second factor" : (body.code ?? finish.status);
  }

  /** Only the request a guess needs. The rest of a wrong try happens in the client, slowly on purpose. */
  async function tries(username: string, count: number) {
    for (let i = 0; i < count; i += 1) {
      const ke1 = await new OpaqueClient(config, ScryptMemHardFn).authInit("x"); if (ke1 instanceof Error) throw ke1;
      await post(h.browser(), "/api/opaque/auth/start", { username, ke1: wire(ke1.serialize()) }, `192.0.2.${i + 1}`);
    }
  }

  test("only the proven password session sees the verified SMS suffix on its second-factor screen", async () => {
    const b = h.browser();
    const known = await identify(b, MEMBER);
    const unknown = await identify(h.browser(), NOBODY);
    expect(icons(known)).toContain("sms");
    expect(known.remediation.value[0].ui).toEqual(unknown.remediation.value[0].ui);
    for (const view of [known, unknown]) expect(JSON.stringify(view.remediation)).not.toMatch(/•|0135/);
    const wrong = await signIn(b, MEMBER, "wrong password", { enroll: false });
    expect(wrong.finish).toBeNull();
    expect(wrong.body).not.toHaveProperty("stepUpChallenge");
    const path = "/api/security/step-up/challenge";
    const unauthorized = await b.call(path);
    expect(unauthorized.status).toBe(401);
    expect(await unauthorized.text()).not.toContain("•");

    const signed = await signIn(b, MEMBER, PASSWORD, { enroll: false });
    expect(signed.body).not.toHaveProperty("stepUpChallenge");
    expect(signed.finish?.status).toBe(200);
    const login = await signed.finish!.json() as any;
    const challenge = await b.call(path);
    expect(challenge.headers.get("Cache-Control")).toBe("no-store");
    const pending = await challenge.json() as any;
    const clientId = await workpassClientId(env);
    const query = new URLSearchParams({ client_id: clientId, redirect_uri: workpassRedirectUri(env),
      response_type: "code", scope: "openid", code_challenge: (await generatePKCEPair()).challenge, code_challenge_method: "S256" });
    const request = new Request(`${ORIGIN}/api/auth/oauth2/authorize?${query}`);
    const opened = await gateAppOpening(env, request, { session: { token: b.token() }, user: { id: memberId } }, `oidc:${clientId}`, { required: true });
    expect(opened?.status).toBe(303);
    const target = new URL(opened!.headers.get("location")!, ORIGIN);
    expect(target.pathname).toBe("/verify-device");
    const openingId = target.searchParams.get("opening");
    const opening = await b.call(`/api/security/app-openings/${openingId}`, { method: "POST", body: {} });
    expect(opening.status).toBe(200);
    expect(opening.headers.get("Cache-Control")).toBe("no-store");
    const openingScreen = await opening.json() as any;
    expect(openingScreen).toMatchObject({ state: "mfa_required", session: true });
    for (const body of [login, pending, openingScreen]) expect(JSON.stringify(body)).not.toContain('"reasons"');
    for (const ui of [login.stepUpChallenge.ui, pending.ui, openingScreen.ui]) {
      const sms = ui.methods.find((entry: any) => entry.key === "sms");
      expect(sms.label).toBe("(•••) ••••-••35번으로 인증 코드 받기");
      expect(sms.send.hint).toBe("35로 끝나는 번호의 뒷자리 4자리를 입력하세요.");
      expect(JSON.stringify(sms)).not.toMatch(/0135|1202555/);
    }
    const error = await b.call("/api/auth/two-factor/send-otp", { method: "POST", body: { channel: "sms", confirm: "9935" } });
    expect(error.status).toBe(400);
    expect(await error.json()).toMatchObject({ error: "번호가 맞지 않아요. 2번 더 틀리면 처음으로 돌아가요.", code: "destination_mismatch" });
    const appError = await appMfaChallenge(env, memberId, ["sms"], b.token());
    expect(appError.status).toBe(403);
    expect(await appError.json()).toMatchObject({ ui: { methods: [{ key: "sms", label: "(•••) ••••-••35번으로 인증 코드 받기" }] } });
  });

  test("after ten tries only both together get in, and no answer tells which was wrong or who exists", async () => {
    for (const email of [MEMBER, PLAIN, NOBODY]) {
      const b = h.browser();
      expect(await login(b, email, "wrong password")).toBe("wrong");
      await tries(email, PASSWORD_TRY_LIMIT - 1);
      // The right password and a wrong one look the same from here on.
      expect(await login(b, email, PASSWORD)).toBe("authenticator_required");
      expect(await login(b, email, "wrong password")).toBe("authenticator_required");
      expect(await login(b, email, PASSWORD, other(await step()))).toBe("wrong");
      expect(await login(b, email, "wrong password", await step(-1))).toBe("wrong");
    }
    // An account without the app stays closed until the window ends.
    expect(await login(h.browser(), PLAIN, PASSWORD, await step())).toBe("wrong");
    const b = h.browser();
    expect(await login(b, MEMBER, PASSWORD, await step())).toBe(200);
    expect(await signedIn(b)).toBe(MEMBER);
    // The app was checked already, so nothing more is asked, and the count starts again.
    expect((await (await b.call("/api/security/step-up/challenge")).json() as any).required).toBe(false);
    expect(await login(h.browser(), MEMBER, PASSWORD)).toBe("second factor");
  }, 30_000);

  test("the company network stands in for the second factor after a password, never after a code", async () => {
    await h.db.prepare("INSERT INTO location_places (id, name, latitude, longitude, radius_m, enabled, allowed_cidrs, created_by, created_at, updated_at) VALUES ('hq', 'HQ', 37.5, 127, 200, 1, ?, 'a', ?, ?)")
      .bind(JSON.stringify(["198.51.100.0/24", "203.0.113.0/24"]), new Date().toISOString(), new Date().toISOString()).run();
    try {
      expect(await login(h.browser(), MEMBER, PASSWORD)).toBe(200);
      const b = h.browser();
      const asked = await askCode(b, MEMBER);
      const answer = await (await enter(b, asked, sent[0]!.otp!)).json() as any;
      expect(answer.stepUpChallenge.required).toBe(true);
    } finally {
      await h.db.prepare("DELETE FROM location_places WHERE id = 'hq'").run();
    }
  });

  test("somebody else's sign-in does not clear the count", async () => {
    await tries(MEMBER, PASSWORD_TRY_LIMIT);
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD); if (ke1 instanceof Error) throw ke1;
    const s = await (await post(h.browser(), "/api/opaque/auth/start", { username: PLAIN, ke1: wire(ke1.serialize()) })).json() as any;
    const done = await client.authFinish(KE2.deserialize(config, unwire(s.ke2)), s.serverIdentity, PLAIN); if (done instanceof Error) throw done;
    expect((await post(h.browser(), "/api/opaque/auth/finish", { username: MEMBER, ke3: wire(done.ke3.serialize()), transcriptId: s.transcriptId })).status).toBe(401);
    expect(await login(h.browser(), PLAIN, PASSWORD)).toBe(200);
    expect(await login(h.browser(), MEMBER, PASSWORD)).toBe("authenticator_required");
  });

  test("a code that opened a sign-in opens no other, beside the password or after it", async () => {
    const code = await step();
    expect(await login(h.browser(), MEMBER, PASSWORD, code)).toBe(200);
    expect(await login(h.browser(), MEMBER, PASSWORD, code)).toBe("wrong");
    const after = h.browser();
    expect(await login(after, MEMBER, PASSWORD)).toBe("second factor");
    const reused = await post(after, "/api/auth/two-factor/verify-totp", { code });
    expect([reused.status, (await reused.json() as any).code]).toEqual([409, "code_used"]);
    // The other way round: the next code answers the second factor, and is over for a password beside it.
    const next = await step(1);
    expect((await post(after, "/api/auth/two-factor/verify-totp", { code: next })).status).toBe(200);
    expect(await login(h.browser(), MEMBER, PASSWORD, next)).toBe("wrong");
  });

  test("one code opens three password tries at most", async () => {
    const code = await step(1);
    for (let i = 0; i < 3; i += 1) expect(await login(h.browser(), MEMBER, "wrong password", code)).toBe("wrong");
    expect(await login(h.browser(), MEMBER, PASSWORD, code)).toBe("wrong");
    expect(await login(h.browser(), MEMBER, "wrong password", "000000")).toBe("wrong");
    expect(await login(h.browser(), MEMBER, PASSWORD, await step())).toBe("code_locked");
  });

  test("an active MFA lock also stops the combined password and app code sign-in", async () => {
    const b = h.browser();
    expect(await login(b, MEMBER, PASSWORD)).toBe("second factor");
    for (let i = 1; i <= 5; i++) {
      const result = await post(b, "/api/auth/two-factor/verify-totp", { code: "invalid" });
      expect(result.status).toBe(i === 5 ? 429 : 401);
    }
    expect(await signedIn(b)).toBeNull();
    const next = h.browser();
    expect(await login(next, MEMBER, PASSWORD, await step())).toBe("wrong");
    expect(await signedIn(next)).toBeNull();
    await h.db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
    expect(await login(next, MEMBER, PASSWORD, await step())).toBe(200);
  });

  test("with the app switched off for everyone nobody is asked for it", async () => {
    env.MFA_ALLOW_TOTP = "off";
    await tries(PLAIN, PASSWORD_TRY_LIMIT);
    expect(await login(h.browser(), PLAIN, PASSWORD)).toBe("wrong");
    env.MFA_ALLOW_TOTP = undefined;
  });

  test("a refused device gets in with both; without an app, or banned, it stays out", async () => {
    Object.assign(env, { FINGERPRINT_SERVER_API_KEY: "server-key", FINGERPRINT_PUBLIC_API_KEY: "public", FINGERPRINT_ALLOWED_ORIGINS: ORIGIN, FINGERPRINT_BLOCK_SIGN_IN: "true" });
    try {
      // No device event at all: the plainest verdict that refuses a sign-in.
      expect(await login(h.browser(), MEMBER, PASSWORD)).toBe("authenticator_required");
      expect(await login(h.browser(), PLAIN, PASSWORD)).toBe(403);
      const b = h.browser();
      expect(await login(b, MEMBER, PASSWORD, await step())).toBe(200);
      expect(await signedIn(b)).toBe(MEMBER);
      const query = new URLSearchParams({ client_id: await workpassClientId(env), redirect_uri: workpassRedirectUri(env),
        response_type: "code", scope: "openid", code_challenge: (await generatePKCEPair()).challenge, code_challenge_method: "S256" });
      const path = `/api/auth/oauth2/authorize?${query}`;
      const authorize = async () => {
        const response = await b.call(path, { headers: { Accept: "text/html", "Sec-Fetch-Mode": "navigate" } });
        expect(response.status).toBe(303);
        const target = new URL(response.headers.get("location")!, ORIGIN);
        expect(target.pathname).toBe("/verify-device");
        return `/api/security/app-openings/${target.searchParams.get("opening")}`;
      };
      const opening = await authorize();
      expect(await (await post(b, opening, {})).json()).toMatchObject({ state: "ready" });
      const passive = await b.call(`${path}&prompt=none`);
      expect(new URL(passive.headers.get("location")!, ORIGIN).searchParams.has("code")).toBe(true);
      await h.db.prepare("DELETE FROM session_mfa_proofs WHERE session_token = ?").bind(b.token()).run();
      const denied = await post(b, await authorize(), {});
      expect(denied.status).toBe(403);
      expect(await denied.json()).toMatchObject({ error: "device_risk_denied" });
      await h.db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind(memberId).run();
      const gate = await evaluateOpaqueLoginGate(env, { userId: memberId, eventId: null, request: new Request(ORIGIN), contextPath: "/x", authenticator: true });
      expect([gate.allowed, gate.action]).toEqual([false, "deny"]);
    } finally {
      for (const name of ["FINGERPRINT_SERVER_API_KEY", "FINGERPRINT_PUBLIC_API_KEY", "FINGERPRINT_ALLOWED_ORIGINS", "FINGERPRINT_BLOCK_SIGN_IN"]) delete env[name];
      await h.db.prepare('UPDATE "user" SET banned = 0 WHERE id = ?').bind(memberId).run();
    }
  });

  test("the code step after the password is one the server draws, only a code, the same for every address", async () => {
    const screens = [];
    for (const email of [MEMBER, NOBODY]) {
      const b = h.browser();
      const { stateHandle } = await identify(b, email);
      const both = await (await post(b, "/idp/idx/challenge", { stateHandle, authenticator: { id: "autPasswordAppWorkPass0005" } })).json() as any;
      screens.push(both.remediation.value[0].ui);
    }
    expect(screens[0].fields.map((field: any) => field.name)).toEqual(["authenticatorCode"]);
    expect(screens[1]).toEqual(screens[0]);
  });
});
