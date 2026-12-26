import { beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { APP_DETAILS, PAIRINGS, PC_UA } from "../mfa/pairing-helper";
import type { PairingStart } from "../../src/mfa/pairing-contract";
import { createAuth } from "../../src/auth/config";
import { opaqueServer } from "../../src/auth/opaque";
import { storeCredentialRecord } from "../../src/auth/opaque-routes";
import { getStepUpChallenge, openStepUpChallenge } from "../../src/security/step-up";
import { signedBrowserDigest } from "../../src/security/browser-device";
import { ADMIN_REAUTH_CODE, SESSION_APP_PATH, SESSION_USE_PATH } from "../../src/security/session-trust-contract";
import { hashSessionToken } from "../../src/users/login-history";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { forgetUsedCodes, harness, ORIGIN, PASSWORD, totpNow } from "../security/hardening-harness";
import { addApprovalDevice } from "../oauth/ciba-device";

const TOKEN_COOKIE = "better-auth.session_token";
const MARKER_COOKIE = "better-auth.dont_remember";
const CHALLENGE_COOKIE = "better-auth.better-auth-passkey";
const MOBILE = { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 Version/18.2 Mobile/15E148 Safari/604.1" };
const DAY_MS = 86_400_000;
const EMAIL = "keep-session@harden.test";
const SETTING = "login.allow_keep_signed_in";
const OPAQUE_FINISH = "/api/opaque/auth/finish";
const PASSKEY_FINISH = "/api/auth/passkey/verify-authentication";
const post = (body: unknown) => ({ method: "POST", body });
const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);

function derInteger(bytes: Uint8Array): Buffer {
  let first = 0;
  while (first < bytes.length - 1 && bytes[first] === 0) first += 1;
  const value = bytes.slice(first);
  const pad = (value[0]! & 128) !== 0;
  return Buffer.concat([Buffer.from(pad ? [2, value.length + 1, 0] : [2, value.length]), value]);
}

describe("keep me signed in", () => {
  const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
  type Browser = ReturnType<typeof h.browser>;
  let userId: string;
  let adminId: string;
  let privateKey: CryptoKey;
  let counter = 0;
  const credentialId = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");

  beforeAll(async () => {
    adminId = await h.setup("rememberadmin");
    const { user } = await createAuth(h.env).api.createUser({ body: { email: EMAIL, name: "Keep session", role: "user" } });
    userId = user.id;
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const { server } = await opaqueServer(h.env);
    const start = await client.registerInit(PASSWORD);
    if (start instanceof Error) throw start;
    const answer = await server.registerInit(start, EMAIL);
    if (answer instanceof Error) throw answer;
    const finish = await client.registerFinish(answer, ORIGIN, EMAIL);
    if (finish instanceof Error) throw finish;
    await storeCredentialRecord(h.env, userId, EMAIL, Uint8Array.from(finish.record.serialize()));

    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    privateKey = pair.privateKey;
    const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const cose = Buffer.concat([
      Buffer.from([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20]), Buffer.from(x!, "base64url"),
      Buffer.from([0x22, 0x58, 0x20]), Buffer.from(y!, "base64url"),
    ]);
    await h.db.prepare('INSERT INTO passkey (id, "publicKey", "userId", "credentialID", counter, "deviceType", "backedUp") VALUES (?, ?, ?, ?, 0, ?, 0)')
      .bind("keep-session-passkey", cose.toString("base64"), userId, credentialId, "singleDevice").run();
  });

  async function opaqueLogin(browser: Browser, rememberMe: unknown, headers?: Record<string, string>) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const response = await browser.call("/api/opaque/auth/start", post({ username: EMAIL, ke1: Buffer.from(ke1.serialize()).toString("base64url") }));
    expect(response.status).toBe(200);
    const { ke2, transcriptId, serverIdentity, credentialIdentifier } = await response.json() as Record<string, string>;
    const done = await client.authFinish(KE2.deserialize(config, [...Buffer.from(ke2!, "base64url")]), serverIdentity!, credentialIdentifier!);
    if (done instanceof Error) throw done;
    return browser.call(OPAQUE_FINISH, { headers, ...post({ username: EMAIL, transcriptId, ke3: Buffer.from(done.ke3.serialize()).toString("base64url"), rememberMe }) });
  }

  async function passkeyLogin(browser: Browser, rememberMe: unknown, headers?: Record<string, string>) {
    const options = await browser.call("/api/auth/passkey/generate-authenticate-options");
    expect(options.status).toBe(200);
    const { challenge } = await options.json() as { challenge: string };
    const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }));
    const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(new URL(ORIGIN).hostname)));
    const flagsAndCounter = Buffer.alloc(5);
    flagsAndCounter[0] = 5;
    flagsAndCounter.writeUInt32BE(++counter, 1);
    const authenticator = Buffer.concat([rpHash, flagsAndCounter]);
    const signed = Buffer.concat([authenticator, new Uint8Array(await crypto.subtle.digest("SHA-256", client))]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signed));
    const integers = Buffer.concat([derInteger(raw.slice(0, 32)), derInteger(raw.slice(32))]);
    const signature = Buffer.concat([Buffer.from([0x30, integers.length]), integers]);
    return browser.call(PASSKEY_FINISH, { headers, ...post({ rememberMe, response: {
      id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {},
      response: { clientDataJSON: client.toString("base64url"), authenticatorData: authenticator.toString("base64url"), signature: signature.toString("base64url") },
    } }) });
  }

  const session = (token: string) => h.db.prepare('SELECT "createdAt", "updatedAt", "expiresAt", "impersonatedBy" FROM "session" WHERE token = ?')
    .bind(token).first<{ createdAt: string; updatedAt: string; expiresAt: string; impersonatedBy: string | null }>();
  const expiry = (row: { expiresAt: string }) => new Date(row.expiresAt).getTime();

  async function expectLogin(browser: Browser, response: Response, remembered: boolean, path: string) {
    expect(response.status).toBe(200);
    const cookies = response.headers.getSetCookie();
    const tokens = cookies.filter((cookie) => cookie.startsWith(`${TOKEN_COOKIE}=`));
    expect(tokens).toHaveLength(1);
    expect(tokens[0]).toMatch(/; HttpOnly/i);
    expect(tokens[0]).toMatch(/; SameSite=Lax/i);
    expect(mobileAge(response)).toBeGreaterThan(14 * 86400 - 10);
    expect(browser.jar.has(MARKER_COOKIE)).toBe(true);
    const stored = (await session(browser.token()))!;
    const lifetime = expiry(stored) - new Date(stored.createdAt).getTime();
    expect(lifetime).toBe(3 * DAY_MS);
    const event = await h.db.prepare("SELECT event_context FROM audit_events WHERE request_path = ? AND outcome = 'success' ORDER BY log_pos DESC LIMIT 1")
      .bind(path).first<{ event_context: string }>();
    expect(JSON.parse(event!.event_context)).toMatchObject({ rememberMe: remembered });
    return stored;
  }

  function mobileAge(response: Response) {
    const lines = response.headers.getSetCookie();
    const age = (name: string) => {
      const issued = lines.filter(line => line.startsWith(`${name}=`));
      expect(issued).toHaveLength(1);
      expect(issued[0]).toMatch(/; HttpOnly/i);
      return Number(/; Max-Age=(\d+)/i.exec(issued[0]!)?.[1]);
    };
    const seconds = age(TOKEN_COOKIE);
    expect(age(MARKER_COOKIE)).toBe(seconds);
    return seconds;
  }

  test.each([{ "User-Agent": PC_UA }, MOBILE])("an installed app starts with thirty idle days and ninety days in its cookies %#", async headers => {
    const browser = h.browser();
    expect((await passkeyLogin(browser, false, headers)).status).toBe(200);
    const token = browser.token();
    const initial = (await session(token))!;
    const start = Date.parse(initial.createdAt);
    const until = new Date(start + 30 * DAY_MS).toISOString();
    try {
      for (const minutes of [1, 5]) {
        setSystemTime(new Date(start + minutes * 60_000));
        const response = await browser.call(SESSION_APP_PATH, { headers, ...post({}) });
        expect(response.status).toBe(200);
        expect(response.headers.get("Cache-Control")).toBe("no-store");
        expect(await response.json()).toEqual({ expiresAt: until });
        expect(mobileAge(response)).toBe(90 * 86400 - minutes * 60);
        expect(browser.token()).toBe(token);
        expect(await session(token)).toEqual({ ...initial, expiresAt: until });
        expect(await h.db.prepare("SELECT 1 FROM trusted_devices WHERE user_id = ?").bind(userId).first()).toBeNull();
      }
      const audit = await h.db.prepare(`SELECT outcome, actor_user_id, event_context FROM audit_events
        WHERE event_type = 'authentication.session.app_lifetime' AND request_path = ? ORDER BY log_pos DESC LIMIT 1`)
        .bind(SESSION_APP_PATH).first<{ outcome: string; actor_user_id: string; event_context: string }>();
      expect(audit).toMatchObject({ outcome: "success", actor_user_id: userId });
      expect(JSON.parse(audit!.event_context)).toMatchObject({ expiresAt: until });

      setSystemTime(new Date(Date.parse(until) - 1000));
      const active = await browser.call("/api/auth/get-session", { headers });
      expect(await active.json()).toMatchObject({ session: { expiresAt: until }, user: { id: userId } });
      expect(active.headers.getSetCookie()).toEqual([]);
      setSystemTime(new Date(Date.parse(until) + 1000));
      expect(await (await browser.call("/api/auth/get-session", { headers })).json()).toBeNull();
    } finally {
      setSystemTime();
    }
  });

  test("the app grant preserves a longer ordinary cap when the trusted settings are shorter", async () => {
    const idle = "/api/admin/settings/session.idle_days";
    const cap = "/api/admin/settings/session.trusted_days";
    const browser = h.browser();
    const headers = { "User-Agent": PC_UA };
    try {
      expect((await h.admin.call(idle, { method: "PUT", body: { value: "7" } })).status).toBe(200);
      expect((await h.admin.call(cap, { method: "PUT", body: { value: "7" } })).status).toBe(200);
      expect((await passkeyLogin(browser, false, headers)).status).toBe(200);
      const before = (await session(browser.token()))!;
      expect(expiry(before) - Date.parse(before.createdAt)).toBe(7 * DAY_MS);
      const response = await browser.call(SESSION_APP_PATH, { headers, ...post({}) });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ expiresAt: before.expiresAt });
      expect(await session(browser.token())).toEqual(before);
      expect(mobileAge(response)).toBeGreaterThan(14 * 86400 - 10);
    } finally {
      expect((await h.admin.call(idle, { method: "DELETE" })).status).toBe(200);
      expect((await h.admin.call(cap, { method: "DELETE" })).status).toBe(200);
    }
  });

  test("the app grant requires a signed-in browser, an empty request and the configured Origin", async () => {
    const browser = h.browser();
    expect((await browser.call(SESSION_APP_PATH, post({}))).status).toBe(401);
    expect((await passkeyLogin(browser, false)).status).toBe(200);
    const token = browser.token();
    const before = (await session(token))!;
    expect((await browser.call(SESSION_APP_PATH, { ...post({}), origin: "https://other.test" })).status).toBe(403);
    expect((await browser.call(SESSION_APP_PATH, { ...post({}), origin: null })).status).toBe(403);
    expect((await browser.call(SESSION_APP_PATH, post({ token: h.admin.token() }))).status).toBe(400);
    expect((await browser.call(SESSION_APP_PATH, post([]))).status).toBe(400);
    try {
      setSystemTime(new Date(Date.parse(before.createdAt) + 600_000));
      const response = await browser.call(SESSION_APP_PATH, post({}));
      expect(response.status).toBe(409);
      expect(await response.json()).toEqual({ code: "not_offered" });
      expect(response.headers.getSetCookie()).toEqual([]);
      expect(await session(token)).toEqual(before);
    } finally {
      setSystemTime();
    }
  });

  test("a phone session survives a five-minute app restart and discovers a waiting pairing", async () => {
    const phone = h.browser();
    const issued = await opaqueLogin(phone, false, MOBILE);
    const before = (await session(phone.token()))!;
    expect(mobileAge(issued)).toBeGreaterThan(14 * 86400 - 10);
    expect(expiry(before) - new Date(before.createdAt).getTime()).toBe(3 * DAY_MS);
    const pc = h.browser();
    expect((await passkeyLogin(pc, true)).status).toBe(200);
    await h.passwordProof(pc.token(), userId);
    const opened = await pc.call(`/api${PAIRINGS}`, { ...post({}), headers: { "User-Agent": PC_UA } });
    expect(opened.status).toBe(201);
    const { status, qr } = await opened.json() as PairingStart;
    const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const publicKeyJwk = await crypto.subtle.exportKey("jwk", key.publicKey);
    try {
      setSystemTime(new Date(Date.now() + 300_000));
      const reopened = h.browser();
      for (const line of issued.headers.getSetCookie()) {
        const name = line.split("=", 1)[0]!;
        if (/; Max-Age=[1-9]/i.test(line) && phone.jar.has(name)) reopened.jar.set(name, phone.jar.get(name)!);
      }
      const active = await reopened.call("/api/auth/get-session", { headers: MOBILE });
      expect(await active.json()).toMatchObject({ user: { id: userId } });
      expect(active.headers.getSetCookie()).toEqual([]);
      const current = (browser: Browser) => browser.call(`/api${PAIRINGS}/current?standalone=1&touchPoints=5`, { headers: MOBILE });
      expect(await (await current(h.admin)).json()).toBeNull();
      expect(await (await current(reopened)).json()).toMatchObject({ state: "waiting_phone", id: status.id });
      const claimed = await reopened.call(`/api${PAIRINGS}/${status.id}/claim`, { headers: MOBILE, ...post({ ...APP_DETAILS, publicKeyJwk, qr }) });
      expect(claimed.status).toBe(200);
      expect(await claimed.json()).toMatchObject({ status: { state: "verified", id: status.id } });
      expect(await session(reopened.token())).toEqual(before);
    } finally {
      setSystemTime();
    }
  });

  test("a tablet passkey session keeps the signed marker and the ordinary cap", async () => {
    const tablet = h.browser();
    const response = await passkeyLogin(tablet, true, { "User-Agent": "Mozilla/5.0 (iPad; CPU OS 17_1 like Mac OS X) Mobile/15E148" });
    expect(response.status).toBe(200);
    const age = mobileAge(response);
    expect(age).toBeGreaterThan(14 * 86400 - 10);
    expect(age).toBeLessThanOrEqual(14 * 86400);
    expect(tablet.jar.get(MARKER_COOKIE)).toMatch(/^true\./);
  });

  test("trusted passkey sign-in on iOS and desktop respects the existing device cap", async () => {
    const browser = h.browser();
    const first = await passkeyLogin(browser, false);
    const cookie = first.headers.getSetCookie().find(line => line.startsWith("workpass-browser="))!.split(";")[0]!;
    const digest = await signedBrowserDigest(h.env, userId, new Request(ORIGIN, { headers: { cookie } }));
    expect(digest).toBeString();
    const until = new Date(Date.now() + 20 * DAY_MS).toISOString();
    await h.db.prepare(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, browser_digest, mfa_verified)
      VALUES ('trusted-passkey', ?, 'trusted-passkey', 'Browser', 'x', 'x', ?, ?, 0)`).bind(userId, until, digest).run();
    try {
      for (const headers of [{ "User-Agent": PC_UA }, MOBILE]) {
        const issued = await passkeyLogin(browser, false, headers);
        expect(issued.status).toBe(200);
        const current = (await session(browser.token()))!;
        expect(current.expiresAt).toBe(until);
        expect(Math.abs(mobileAge(issued) * 1000 - (Date.parse(until) - Date.now()))).toBeLessThan(1500);
        browser.jar.delete(MARKER_COOKIE);
        const active = await browser.call("/api/auth/get-session", { headers });
        expect(await active.json()).toMatchObject({ session: { expiresAt: until } });
        expect(active.headers.getSetCookie()).toEqual([]);
      }
      setSystemTime(new Date(Date.parse(until) + 1));
      expect(await (await browser.call("/api/auth/get-session")).json()).toBeNull();
    } finally {
      setSystemTime();
      await h.db.prepare("DELETE FROM trusted_devices WHERE id = 'trusted-passkey'").run();
    }
  });

  for (const [path, login] of [[OPAQUE_FINISH, opaqueLogin], [PASSKEY_FINISH, passkeyLogin]] as const) {
    test(`${path} uses persistent cookies for both choices and clears them on sign-out`, async () => {
      const browser = h.browser();
      await expectLogin(browser, await login(browser, false), false, path);
      const remembered = await login(browser, true);
      await expectLogin(browser, remembered, true, path);
      await expectLogin(browser, await login(browser, false), false, path);

      const token = browser.token();
      const signOut = await browser.call("/api/auth/sign-out", post({}));
      expect(signOut.status).toBe(200);
      for (const cookie of [TOKEN_COOKIE, MARKER_COOKIE, "better-auth.session_data", ...(path === PASSKEY_FINISH ? [CHALLENGE_COOKIE] : [])]) {
        expect(signOut.headers.getSetCookie().some((line) => line.startsWith(`${cookie}=;`) && /; Max-Age=0/i.test(line))).toBe(true);
      }
      // Only the browser id stays: it outlives sign-out so the next sign-in is the same device.
      expect([...browser.jar.keys()]).toEqual(["workpass-browser"]);
      expect(await session(token)).toBeNull();
    });

    test(`${path} ignores missing and malformed account-memory choices`, async () => {
      for (const choice of [undefined, "true"]) {
        const browser = h.browser();
        await expectLogin(browser, await login(browser, choice), false, path);
      }
    });
  }

  test("the admin setting is public and applies only to new sessions", async () => {
    const settings = await h.admin.call("/api/admin/settings");
    expect(await settings.json()).toMatchObject({ settings: expect.arrayContaining([
      expect.objectContaining({ key: SETTING, group: "login", default: "on", label: "로그인 상태 유지",
        description: "로그인 화면에서 고르면 로그아웃한 뒤에도 이메일이 남아 있어요. 로그인 기간은 바뀌지 않아요." }),
    ]) });
    const current = h.browser();
    const before = await expectLogin(current, await passkeyLogin(current, true), true, PASSKEY_FINISH);
    expect(await (await current.call("/api/config/login")).json()).toMatchObject({ login: { passkey: true, keepSignedIn: true } });
    const path = `/api/admin/settings/${SETTING}`;
    expect((await h.admin.call(path, { method: "PUT", body: { value: "off" } })).status).toBe(200);
    try {
      expect(await (await current.call("/api/config/login")).json()).toMatchObject({ login: { passkey: true, keepSignedIn: false } });
      expect(await session(current.token())).toEqual(before);
      for (const [signInPath, login] of [[OPAQUE_FINISH, opaqueLogin], [PASSKEY_FINISH, passkeyLogin]] as const) {
        const browser = h.browser();
        await expectLogin(browser, await login(browser, true), false, signInPath);
      }
    } finally {
      expect((await h.admin.call(path, { method: "DELETE" })).status).toBe(200);
    }
  });

  for (const [path, login] of [[OPAQUE_FINISH, opaqueLogin], [PASSKEY_FINISH, passkeyLogin]] as const) {
    test(`${path} never extends the idle deadline on a passive session read`, async () => {
      const browser = h.browser();
      const initial = await expectLogin(browser, await login(browser, true), true, path);
      const token = browser.token();
      const tokenOnly = h.browser();
      tokenOnly.jar.set(TOKEN_COOKIE, browser.jar.get(TOKEN_COOKIE)!);
      try {
        setSystemTime(new Date(expiry(initial) - 1_000));
        const used = await browser.call("/api/auth/get-session");
        expect((await used.json() as { user: { id: string } }).user.id).toBe(userId);
        expect(used.headers.getSetCookie()).toEqual([]);
        expect(await session(token)).toEqual(initial);

        // Replaying only the session token cannot opt it into sliding expiry.
        const restored = await tokenOnly.call("/api/auth/get-session");
        expect(restored.status).toBe(200);
        expect(restored.headers.getSetCookie()).toEqual([]);
        expect(await session(token)).toEqual(initial);

        setSystemTime(new Date(expiry(initial) + 1_000));
        expect(await (await browser.call("/api/auth/get-session")).json()).toBeNull();
        expect(await session(token)).toBeNull();
      } finally {
        setSystemTime();
      }
    });
  }

  test("OPAQUE second-factor challenges still block protected account actions for both choices", async () => {
    await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(userId).run();
    try {
      for (const rememberMe of [false, true]) {
        const browser = h.browser();
        const response = await opaqueLogin(browser, rememberMe);
        expect(await response.clone().json()).toMatchObject({ stepUpChallenge: { required: true, methods: ["otp"] } });
        await expectLogin(browser, response, rememberMe, OPAQUE_FINISH);
        expect((await browser.call("/api/auth/revoke-other-sessions", post({}))).status).toBe(403);
      }
    } finally {
      await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 0 WHERE id = ?').bind(userId).run();
    }
  });

  test("a passkey login cannot bypass a pending risk challenge with either choice", async () => {
    for (const rememberMe of [false, true]) {
      const browser = h.browser();
      await expectLogin(browser, await passkeyLogin(browser, rememberMe), rememberMe, PASSKEY_FINISH);
      await openStepUpChallenge({ env: h.env, userId, sessionToken: browser.token(), reasons: ["risk"], requestPath: PASSKEY_FINISH });
      expect((await browser.call("/api/auth/revoke-other-sessions", post({}))).status).toBe(403);
      const refused = await browser.call(SESSION_APP_PATH, post({}));
      expect(refused.status).toBe(409);
      expect(await refused.json()).toEqual({ code: "not_offered" });
    }
  });

  test("passkey sign-in asks privileged users for their enrolled second factor", async () => {
    const challenge = "/api/security/step-up/challenge";
    const adminPaths = ["/api/admin/audit-events", "/api/auth/admin/list-users"];
    const existing = h.browser();
    const enrollment = h.browser();
    const setRole = (role: string) => h.db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind(role, userId).run();
    const verify = "/api/auth/two-factor/verify-totp";
    await setRole("admin");
    try {
      const passkeyOnly = await passkeyLogin(existing, false);
      expect(passkeyOnly.status).toBe(200);
      expect(await passkeyOnly.json()).not.toHaveProperty("stepUpChallenge");
      expect(await (await existing.call(challenge)).json()).toEqual({ required: false, state: "none" });
      for (const path of adminPaths) expect((await existing.call(path)).status).toBe(200);

      expect((await passkeyLogin(enrollment, false)).status).toBe(200);
      await grantEnrollGate(h.db);
      const enabled = await enrollment.call("/api/auth/two-factor/enable", post({ password: PASSWORD, method: "totp" }));
      expect(enabled.status).toBe(200);
      const { totpURI } = await enabled.json() as { totpURI: string };
      const secret = new URL(totpURI).searchParams.get("secret")!;
      expect((await enrollment.call(verify, post({ code: await totpNow(secret) }))).status).toBe(200);

      const fresh = h.browser();
      const signed = await passkeyLogin(fresh, false);
      expect(signed.status).toBe(200);
      const { stepUpChallenge } = await signed.json() as { stepUpChallenge: { ui: { methods: { key: string }[] } } };
      expect(stepUpChallenge).toMatchObject({ required: true, ui: { description: expect.stringContaining("2차 인증을 필수로") } });
      expect(stepUpChallenge.ui.methods.map(({ key }) => key)).toContain("totp");
      expect(stepUpChallenge.ui.methods.map(({ key }) => key)).not.toContain("passkey");
      for (const browser of [fresh, existing]) {
        for (const path of adminPaths) expect((await browser.call(path)).status).toBe(403);
        const pending = await (await browser.call(challenge)).json();
        expect(pending).toMatchObject({ required: true, ui: stepUpChallenge.ui, state: "pending" });
        expect((await getStepUpChallenge(h.env, browser.token())).reasons).toEqual(["mfa_required"]);
      }
      for (const browser of [fresh, existing]) {
        setSystemTime(new Date(Date.now() + 30_000));
        expect((await browser.call(verify, post({ code: await totpNow(secret) }))).status).toBe(200);
        expect(await (await browser.call(challenge)).json()).toMatchObject({ required: false, state: "satisfied" });
        for (const path of adminPaths) expect((await browser.call(path)).status).toBe(200);
      }

      await setRole("user");
      const ordinary = h.browser();
      const response = await passkeyLogin(ordinary, false);
      expect(response.status).toBe(200);
      expect(await response.json()).not.toHaveProperty("stepUpChallenge");
      expect(await (await ordinary.call(challenge)).json()).toEqual({ required: false, state: "none" });
    } finally {
      setSystemTime();
      await setRole("user");
      await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 0 WHERE id = ?').bind(userId).run();
      await h.db.prepare('DELETE FROM "twoFactor" WHERE "userId" = ?').bind(userId).run();
    }
  });

  test("phone approval can answer a privileged passkey sign-in on its own", async () => {
    const phone = h.browser();
    expect((await opaqueLogin(phone, false, MOBILE)).status).toBe(200);
    const device = await addApprovalDevice(h.env, userId);
    await h.db.prepare("UPDATE mfa_push_devices SET device_kind = 'phone' WHERE id = ?").bind(device.id).run();
    await h.db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("admin", userId).run();
    try {
      const browser = h.browser();
      const signed = await passkeyLogin(browser, false);
      expect(signed.status).toBe(200);
      expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true, methods: ["workpass_push"] } });
      expect((await browser.call("/api/admin/audit-events")).status).toBe(403);

      const push = "/api/mfa/push/challenges";
      const started = await browser.call(push, post({}));
      expect(started.status).toBe(201);
      const { challengeId, number } = await started.json() as { challengeId: string; number: number };
      const nonce = await h.db.prepare("SELECT challenge_nonce FROM mfa_push_challenges WHERE id = ?")
        .bind(challengeId).first<string>("challenge_nonce");
      const signature = await device.sign(`workpass:push:v1:${challengeId}:approve:${number}:${nonce}`);
      const approved = await phone.call(`${push}/${challengeId}/respond`, { headers: MOBILE, ...post({
        deviceId: device.id, action: "approve", selectedNumber: number, signature,
      }) });
      expect(await approved.json()).toEqual({ status: "approved" });
      expect((await browser.call("/api/admin/audit-events")).status).toBe(200);
    } finally {
      await h.db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("user", userId).run();
      await h.db.prepare("DELETE FROM mfa_push_devices WHERE id = ?").bind(device.id).run();
    }
  });

  test("administrator impersonation retains its one-hour session and restores the original session", async () => {
    const administrator = h.admin.token();
    const before = await session(administrator);
    const response = await h.admin.call("/api/auth/admin/impersonate-user", post({ userId, rememberMe: true }));
    expect(response.status).toBe(200);
    const impersonated = (await session(h.admin.token()))!;
    expect(impersonated.impersonatedBy).toBe(adminId);
    expect(Math.abs(expiry(impersonated) - new Date(impersonated.createdAt).getTime() - 3_600_000)).toBeLessThan(1_000);
    const issued = response.headers.getSetCookie().find((line) => line.startsWith(`${TOKEN_COOKIE}=`) && !line.startsWith(`${TOKEN_COOKIE}=;`));
    expect(issued).toBeDefined();
    expect(issued).toMatch(/; Max-Age=(?:3599|3600)\b/i);
    expect((await h.admin.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
    expect(await session(h.admin.token())).toEqual(impersonated);
    const refused = await h.admin.call(SESSION_APP_PATH, post({}));
    expect(refused.status).toBe(409);
    expect(await refused.json()).toEqual({ code: "not_offered" });
    expect((await h.admin.call("/api/auth/admin/stop-impersonating", post({}))).status).toBe(200);
    expect(h.admin.token()).toBe(administrator);
    expect(await session(administrator)).toEqual(before);
  });

  test("password rotation gives the mobile cookie pair only the remaining lifetime", async () => {
    const browser = h.browser();
    const email = "mobile-rotation@harden.test";
    await createAuth(h.env).api.createUser({ body: { email, name: "Test", role: "user", password: PASSWORD } });
    const signedIn = await browser.call("/api/auth/sign-in/email", {
      headers: MOBILE, ...post({ email, password: PASSWORD, rememberMe: true }),
    });
    expect(signedIn.status).toBe(200);
    expect(mobileAge(signedIn)).toBeGreaterThan(14 * 86400 - 10);
    const initial = (await session(browser.token()))!;
    try {
      setSystemTime(new Date(expiry(initial) - 3_600_000));
      const response = await browser.call("/api/auth/change-password", {
        headers: MOBILE, ...post({ currentPassword: PASSWORD, newPassword: "Change-Account-Password-Only-12", revokeOtherSessions: true }),
      });
      expect(response.status).toBe(200);
      expect(mobileAge(response)).toBe(11 * 86400 + 3600);
      expect(expiry((await session(browser.token()))!)).toBe(expiry(initial));
    } finally {
      setSystemTime();
    }
  });

  test("real use slides the idle deadline hourly and stops at the original cap", async () => {
    const browser = h.browser();
    expect((await passkeyLogin(browser, false)).status).toBe(200);
    const token = browser.token();
    const initial = (await session(token))!;
    const start = Date.parse(initial.createdAt);
    const use = () => browser.call(SESSION_USE_PATH, { method: "POST" });
    try {
      setSystemTime(new Date(start + 2 * DAY_MS));
      expect((await browser.call(SESSION_USE_PATH, { method: "POST", origin: "https://other.test" })).status).toBe(403);
      await browser.call("/api/me/notifications");
      await browser.call("/api/ciba/pending");
      await browser.call(`/api${PAIRINGS}/current?standalone=1&touchPoints=5`);
      expect(await session(token)).toEqual(initial);
      expect((await use()).status).toBe(204);
      const first = (await session(token))!;
      expect(expiry(first)).toBe(start + 5 * DAY_MS);
      setSystemTime(new Date(start + 2 * DAY_MS + 59 * 60_000));
      expect((await use()).status).toBe(204);
      expect(await session(token)).toEqual(first);
      for (const days of [4, 6, 8, 10, 12, 13]) {
        setSystemTime(new Date(start + days * DAY_MS));
        expect((await use()).status).toBe(204);
        expect(expiry((await session(token))!)).toBe(start + Math.min(days + 3, 14) * DAY_MS);
      }
      setSystemTime(new Date(start + 14 * DAY_MS + 1));
      expect((await use()).status).toBe(401);
    } finally {
      setSystemTime();
    }
  });

  test("only an activated top-level public OIDC authorize navigation slides the idle deadline", async () => {
    const browser = h.browser();
    expect((await passkeyLogin(browser, false)).status).toBe(200);
    const token = browser.token();
    const initial = (await session(token))!;
    const now = Date.parse(initial.createdAt) + 2 * DAY_MS;
    const activated = { Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1" };
    const authorize = new URL((await browser.call("/auth/login")).headers.get("location")!);
    const path = `${authorize.pathname}${authorize.search}`;
    expect(authorize.pathname).toBe("/oauth2/v1/authorize");
    try {
      setSystemTime(new Date(now));
      for (const [requestPath, headers] of [
        [path, { Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" }],
        [path, { ...activated, "Sec-Fetch-Dest": "iframe" }],
        [path, { ...activated, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty" }],
        [`${path}&prompt=none`, activated],
      ] as const) {
        await browser.call(requestPath, { headers });
        expect(await session(token)).toEqual(initial);
      }
      const params = new URLSearchParams(authorize.search);
      params.set("prompt", "none");
      const clientId = params.get("client_id")!;
      const requestUri = `urn:ietf:params:oauth:request_uri:${Buffer.alloc(32, 7).toString("base64url")}`;
      await h.db.prepare("INSERT INTO oauth_par_requests (request_uri, client_id, params_json, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
        .bind(requestUri, clientId, JSON.stringify([...params]), new Date(now).toISOString(), new Date(now + 60_000).toISOString()).run();
      const pushed = await browser.call(`${authorize.pathname}?${new URLSearchParams({ client_id: clientId, request_uri: requestUri })}`, { headers: activated });
      expect(pushed.status).toBe(302);
      expect(await session(token)).toEqual(initial);
      expect((await browser.call(path, { headers: activated })).status).toBe(302);
      expect(expiry((await session(token))!)).toBe(now + 3 * DAY_MS);
    } finally {
      setSystemTime();
    }
  });

  test("the idle duration is capped and changing settings preserves earlier grants", async () => {
    const initialBrowser = h.browser();
    expect((await passkeyLogin(initialBrowser, false)).status).toBe(200);
    const initial = (await session(initialBrowser.token()))!;
    const max = "/api/admin/settings/session.max_days";
    try {
      expect((await h.admin.call(max, { method: "PUT", body: { value: "1" } })).status).toBe(200);
      const shorter = h.browser();
      const signed = await passkeyLogin(shorter, false);
      expect(signed.status).toBe(200);
      expect(mobileAge(signed)).toBeGreaterThan(86400 - 10);
      const grant = (await session(shorter.token()))!;
      const start = Date.parse(grant.createdAt);
      expect(expiry(grant)).toBe(start + DAY_MS);
      setSystemTime(new Date(start + 6 * 3_600_000));
      expect((await shorter.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
      expect(expiry((await session(shorter.token()))!)).toBe(expiry(grant));
      expect((await initialBrowser.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
      expect(expiry((await session(initialBrowser.token()))!)).toBe(Date.now() + 3 * DAY_MS);
      expect(Date.parse(initial.createdAt)).toBeLessThan(Date.now());
    } finally {
      setSystemTime();
      expect((await h.admin.call(max, { method: "DELETE" })).status).toBe(200);
    }
  });

  test("the installed app slides to ninety days without a device trust", async () => {
    const browser = h.browser();
    expect((await passkeyLogin(browser, false)).status).toBe(200);
    expect((await browser.call(SESSION_APP_PATH, post({}))).status).toBe(200);
    const token = browser.token();
    const initial = (await session(token))!;
    const start = Date.parse(initial.createdAt);
    try {
      for (const days of [20, 40, 60, 80]) {
        setSystemTime(new Date(start + days * DAY_MS));
        expect((await browser.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
        expect(expiry((await session(token))!)).toBe(start + Math.min(days + 30, 90) * DAY_MS);
      }
      setSystemTime(new Date(start + 90 * DAY_MS + 1));
      expect((await browser.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(401);
    } finally {
      setSystemTime();
    }
  });

  test("an expired unanswered challenge stays blocking and activity leaves its deadline alone", async () => {
    const browser = h.browser();
    expect((await passkeyLogin(browser, false)).status).toBe(200);
    const token = browser.token();
    const initial = (await session(token))!;
    await openStepUpChallenge({ env: h.env, userId, sessionToken: token, reasons: ["risk"], requestPath: PASSKEY_FINISH });
    try {
      setSystemTime(new Date(Date.parse(initial.createdAt) + DAY_MS));
      const { cleanupStepUpChallenges, getStepUpChallenge } = await import("../../src/security/step-up");
      await cleanupStepUpChallenges(h.env, new Date());
      expect((await getStepUpChallenge(h.env, token, true)).state).toBe("expired");
      expect((await browser.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
      expect(await session(token)).toEqual(initial);
    } finally {
      setSystemTime();
    }
  });

  test("admin and delegated admin freshness uses the original sign-in through rotation", async () => {
    const browser = h.browser();
    const email = "admin-freshness@harden.test";
    const { user } = await createAuth(h.env).api.createUser({ body: { email, name: "Test", role: "admin", password: PASSWORD } });
    expect((await browser.call("/api/auth/sign-in/email", post({ email, password: PASSWORD }))).status).toBe(200);
    const initial = (await session(browser.token()))!;
    const start = Date.parse(initial.createdAt);
    const areas = ["/api/admin/settings", "/api/auth/admin/list-users", "/api/security/trusted-devices/user/test"];
    try {
      setSystemTime(new Date(start + 12 * 3_600_000));
      expect((await browser.call(areas[0]!)).status).toBe(200);
      setSystemTime(new Date(start + 12 * 3_600_000 + 1));
      expect((await browser.call(SESSION_USE_PATH, { method: "POST" })).status).toBe(204);
      expect((await browser.call("/api/auth/change-password", post({ currentPassword: PASSWORD, newPassword: "Admin-Rotation-Password-12", revokeOtherSessions: true }))).status).toBe(200);
      expect((await session(browser.token()))!.createdAt).toBe(initial.createdAt);
      for (const path of areas) {
        const response = await browser.call(path, { method: path.includes("trusted-devices") ? "DELETE" : "GET" });
        expect(response.status).toBe(403);
        expect(await response.json()).toMatchObject({ error: expect.any(String), code: ADMIN_REAUTH_CODE });
      }
      const cookie = [...browser.jar].map(([key, value]) => `${key}=${value}`).join("; ");
      const direct = await createAuth(h.env).handler(new Request(`${ORIGIN}/api/auth/admin/list-users`, { headers: { cookie } }));
      expect(direct.status).toBe(403);
      expect(await direct.json()).toMatchObject({ code: ADMIN_REAUTH_CODE });
      await h.db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("auditor", user.id).run();
      const delegated = await browser.call("/api/admin/audit-events");
      expect(delegated.status).toBe(403);
      expect(await delegated.json()).toMatchObject({ code: ADMIN_REAUTH_CODE });
    } finally {
      setSystemTime();
    }
  });

  test.each(["ordinary", "app"])("a trusted session keeps its deadline through 2FA rotation and a password change restores the %s deadline", async kind => {
    const browser = h.browser();
    const email = `trusted-rotation-${kind}@harden.test`;
    const headers = { "User-Agent": PC_UA };
    const deviceId = `trusted-rotation-${kind}`;
    const checkId = `rotation-check-${kind}`;
    const { user } = await createAuth(h.env).api.createUser({ body: { email, name: "Test", role: "user", password: PASSWORD } });
    const signedIn = await browser.call("/api/auth/sign-in/email", post({ email, password: PASSWORD }));
    const cookie = signedIn.headers.getSetCookie().find(line => line.startsWith("workpass-browser="))!.split(";")[0]!;
    const digest = await signedBrowserDigest(h.env, user.id, new Request(ORIGIN, { headers: { cookie } }));
    const until = new Date(Date.now() + 12 * DAY_MS).toISOString();
    await h.db.prepare(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, browser_digest)
      VALUES (?, ?, ?, 'Browser', 'x', 'x', ?, ?)`).bind(deviceId, user.id, deviceId, until, digest).run();
    const issued = await browser.call("/api/auth/sign-in/email", post({ email, password: PASSWORD }));
    expect(issued.status).toBe(200);
    const start = (await session(browser.token()))!;
    expect(start.expiresAt).toBe(until);
    const expectedExpiry = kind === "app" ? new Date(Date.parse(start.createdAt) + 30 * DAY_MS).toISOString() : until;
    if (kind === "app") {
      const extended = await browser.call(SESSION_APP_PATH, { headers, ...post({}) });
      expect(extended.status).toBe(200);
      expect(await extended.json()).toEqual({ expiresAt: expectedExpiry });
    }
    await grantEnrollGate(h.db);
    const enabled = await browser.call("/api/auth/two-factor/enable", post({ password: PASSWORD, method: "totp" }));
    expect(enabled.status).toBe(200);
    const { totpURI } = await enabled.json() as { totpURI: string };
    const beforeVerification = browser.token();
    expect(await session(beforeVerification)).toMatchObject({ createdAt: start.createdAt, expiresAt: expectedExpiry });
    const checkedAt = new Date().toISOString();
    await h.db.prepare(`INSERT INTO device_check_signals (id,user_id,session_token_hash,source,action,checked_at,verdict,visitor_digest)
      VALUES (?, ?, ?, 'fingerprint', 'login.password', ?, 'allow', ?)`)
      .bind(checkId, user.id, await hashSessionToken(beforeVerification), checkedAt, deviceId).run();
    const verified = await browser.call("/api/auth/two-factor/verify-totp", { headers, ...post({ code: await totpNow(new URL(totpURI).searchParams.get("secret")!) }) });
    expect(verified.status).toBe(200);
    const token = browser.token();
    expect(token).not.toBe(beforeVerification);
    expect(await session(token)).toMatchObject({ createdAt: start.createdAt, expiresAt: expectedExpiry });
    expect(mobileAge(verified)).toBeGreaterThan(13 * 86400);
    expect(await h.db.prepare("SELECT session_token_hash, checked_at, completed FROM device_check_signals WHERE id = ?").bind(checkId).first())
      .toEqual({ session_token_hash: await hashSessionToken(token), checked_at: checkedAt, completed: 1 });
    const changed = await browser.call("/api/auth/change-password", { headers, ...post({ currentPassword: PASSWORD, newPassword: "Trusted-Account-Password-Only-12", revokeOtherSessions: true }) });
    expect(changed.status).toBe(200);
    expect(await h.db.prepare("SELECT revoked_at FROM trusted_devices WHERE id = ?").bind(deviceId).first<{ revoked_at: string | null }>())
      .toMatchObject({ revoked_at: expect.any(String) });
    const after = (await session(browser.token()))!;
    expect(after.createdAt).toBe(start.createdAt);
    expect(Date.parse(after.expiresAt)).toBe(Date.parse(start.createdAt) + (kind === "app" ? 30 : 3) * DAY_MS);
    if (kind === "app") expect(mobileAge(changed)).toBeGreaterThan(90 * 86400 - 10);
  });

  test("an untrusted desktop app keeps both persistent cookies and its original deadline through password and 2FA rotation", async () => {
    const browser = h.browser();
    const email = "desktop-app-rotation@harden.test";
    const headers = { "User-Agent": PC_UA };
    await createAuth(h.env).api.createUser({ body: { email, name: "Test", role: "user", password: PASSWORD } });
    expect((await browser.call("/api/auth/sign-in/email", { headers, ...post({ email, password: PASSWORD }) })).status).toBe(200);
    expect((await browser.call(SESSION_APP_PATH, { headers, ...post({}) })).status).toBe(200);
    const original = browser.token();
    const initial = (await session(original))!;
    const remaining = 2 * 3600;
    const newPassword = "Desktop-App-Password-Only-12";
    try {
      setSystemTime(new Date(expiry(initial) - remaining * 1000));
      const changed = await browser.call("/api/auth/change-password", { headers, ...post({ currentPassword: PASSWORD, newPassword, revokeOtherSessions: true }) });
      expect(changed.status).toBe(200);
      expect(browser.token()).not.toBe(original);
      expect(mobileAge(changed)).toBe(60 * 86400 + remaining);
      await grantEnrollGate(h.db);
      const enabled = await browser.call("/api/auth/two-factor/enable", { headers, ...post({ password: newPassword, method: "totp" }) });
      expect(enabled.status).toBe(200);
      const { totpURI } = await enabled.json() as { totpURI: string };
      const before = browser.token();
      const verified = await browser.call("/api/auth/two-factor/verify-totp", { headers, ...post({ code: await totpNow(new URL(totpURI).searchParams.get("secret")!) }) });
      expect(verified.status).toBe(200);
      expect(browser.token()).not.toBe(before);
      expect(mobileAge(verified)).toBe(60 * 86400 + remaining);
      expect(await session(browser.token())).toMatchObject({ createdAt: initial.createdAt, expiresAt: initial.expiresAt });
      expect((await browser.call(SESSION_APP_PATH, { headers, ...post({}) })).status).toBe(409);
    } finally {
      setSystemTime();
    }
  });

  test("development password login preserves the short session through MFA rotation and always asks an administrator", async () => {
    const emailPath = "/api/auth/sign-in/email";
    const browser = h.browser();
    const signedIn = await browser.call(emailPath, post({ email: "rememberadmin@harden.test", password: PASSWORD, rememberMe: "true" }));
    const original = await expectLogin(browser, signedIn, false, emailPath);
    const token = browser.token();
    await grantEnrollGate(h.db);
    const enable = await browser.call("/api/auth/two-factor/enable", post({ password: PASSWORD, method: "totp" }));
    expect(enable.status).toBe(200);
    const { totpURI } = await enable.json() as { totpURI: string };
    const secret = new URL(totpURI).searchParams.get("secret")!;
    const verifyPath = "/api/auth/two-factor/verify-totp";
    let verified: Response;
    try {
      setSystemTime(new Date(new Date(original.createdAt).getTime() + 120_000));
      verified = await browser.call(verifyPath, { headers: MOBILE, ...post({ code: await totpNow(secret) }) });
      expect(mobileAge(verified)).toBe(14 * 86400 - 120);
    } finally {
      setSystemTime();
    }
    expect(verified.status).toBe(200);
    expect(browser.token()).not.toBe(token);
    expect(await session(browser.token())).toMatchObject({ createdAt: original.createdAt, expiresAt: original.expiresAt });
    expect(browser.jar.has(MARKER_COOKIE)).toBe(true);

    await browser.call("/api/auth/sign-out", post({}));
    const signIn = (rememberMe: boolean) => browser.call("/api/auth/sign-in/username", post({ username: "rememberadmin", password: PASSWORD, rememberMe }));
    expect(await (await signIn(true)).json()).toMatchObject({ twoFactorRedirect: true });
    expect(browser.jar.has(TOKEN_COOKIE)).toBe(false);
    await forgetUsedCodes(h.db);
    expect((await browser.call(verifyPath, post({ code: await totpNow(secret), trustDevice: true }))).status).toBe(200);
    const short = (await session(browser.token()))!;
    expect(expiry(short) - new Date(short.createdAt).getTime()).toBe(3 * DAY_MS);
    expect(browser.jar.has(MARKER_COOKIE)).toBe(true);
    expect(browser.jar.has("better-auth.trust_device")).toBe(true);

    await browser.call("/api/auth/sign-out", post({}));
    const remembered = await signIn(true);
    expect(await remembered.json()).toMatchObject({ twoFactorRedirect: true });
    expect(browser.jar.has(TOKEN_COOKIE)).toBe(false);
  });
});
