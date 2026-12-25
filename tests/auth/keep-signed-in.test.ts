import { beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { createAuth } from "../../src/auth/config";
import { opaqueServer } from "../../src/auth/opaque";
import { storeCredentialRecord } from "../../src/auth/opaque-routes";
import { openStepUpChallenge } from "../../src/security/step-up";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { forgetUsedCodes, harness, ORIGIN, PASSWORD, totpNow } from "../security/hardening-harness";

const TOKEN_COOKIE = "better-auth.session_token";
const MARKER_COOKIE = "better-auth.dont_remember";
const CHALLENGE_COOKIE = "better-auth.better-auth-passkey";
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

  async function opaqueLogin(browser: Browser, rememberMe: unknown) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const response = await browser.call("/api/opaque/auth/start", post({ username: EMAIL, ke1: Buffer.from(ke1.serialize()).toString("base64url") }));
    expect(response.status).toBe(200);
    const { ke2, transcriptId, serverIdentity, credentialIdentifier } = await response.json() as Record<string, string>;
    const done = await client.authFinish(KE2.deserialize(config, [...Buffer.from(ke2!, "base64url")]), serverIdentity!, credentialIdentifier!);
    if (done instanceof Error) throw done;
    return browser.call(OPAQUE_FINISH, post({ username: EMAIL, transcriptId, ke3: Buffer.from(done.ke3.serialize()).toString("base64url"), rememberMe }));
  }

  async function passkeyLogin(browser: Browser, rememberMe: unknown) {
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
    return browser.call(PASSKEY_FINISH, post({ rememberMe, response: {
      id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {},
      response: { clientDataJSON: client.toString("base64url"), authenticatorData: authenticator.toString("base64url"), signature: signature.toString("base64url") },
    } }));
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
    if (remembered) {
      expect(tokens[0]).toMatch(/; Max-Age=604800/i);
      expect(browser.jar.has(MARKER_COOKIE)).toBe(false);
    } else {
      expect(tokens[0]).not.toMatch(/; (?:Max-Age|Expires)=/i);
      expect(cookies.filter((cookie) => cookie.startsWith(`${MARKER_COOKIE}=`))).toEqual([
        expect.stringMatching(/^better-auth\.dont_remember=true\.[^;]+; (?!.*(?:Max-Age|Expires)=)/i),
      ]);
      expect(browser.jar.has(MARKER_COOKIE)).toBe(true);
    }
    const stored = (await session(browser.token()))!;
    const lifetime = expiry(stored) - new Date(stored.createdAt).getTime();
    if (remembered) expect(Math.abs(lifetime - 7 * DAY_MS)).toBeLessThan(1_000);
    else expect(lifetime).toBe(DAY_MS);
    const event = await h.db.prepare("SELECT event_context FROM audit_events WHERE request_path = ? AND outcome = 'success' ORDER BY log_pos DESC LIMIT 1")
      .bind(path).first<{ event_context: string }>();
    expect(JSON.parse(event!.event_context)).toMatchObject({ rememberMe: remembered });
    return stored;
  }

  for (const [path, login] of [[OPAQUE_FINISH, opaqueLogin], [PASSKEY_FINISH, passkeyLogin]] as const) {
    test(`${path} applies both choices and clears the previous choice and cookies`, async () => {
      const browser = h.browser();
      await expectLogin(browser, await login(browser, false), false, path);
      const remembered = await login(browser, true);
      await expectLogin(browser, remembered, true, path);
      expect(remembered.headers.getSetCookie()).toContainEqual(expect.stringMatching(/^better-auth\.dont_remember=; .*Max-Age=0/i));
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

    test(`${path} defaults missing and malformed choices to a short session`, async () => {
      for (const choice of [undefined, "true"]) {
        const browser = h.browser();
        await expectLogin(browser, await login(browser, choice), false, path);
      }
    });
  }

  test("the admin setting is public and applies only to new sessions", async () => {
    const settings = await h.admin.call("/api/admin/settings");
    expect(await settings.json()).toMatchObject({ settings: expect.arrayContaining([
      expect.objectContaining({ key: SETTING, group: "login", default: "on", label: "로그인 상태 유지" }),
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

  test("short sessions never slide while remembered sessions refresh after the update age", async () => {
    const short = h.browser();
    const long = h.browser();
    const shortRow = await expectLogin(short, await opaqueLogin(short, false), false, OPAQUE_FINISH);
    const longRow = await expectLogin(long, await passkeyLogin(long, true), true, PASSKEY_FINISH);
    const shortToken = short.token();
    const longToken = long.token();
    const tokenOnly = h.browser();
    tokenOnly.jar.set(TOKEN_COOKIE, short.jar.get(TOKEN_COOKIE)!);
    try {
      setSystemTime(new Date(expiry(shortRow) - 1_000));
      const used = await short.call("/api/auth/get-session");
      expect((await used.json() as { user: { id: string } }).user.id).toBe(userId);
      expect(used.headers.getSetCookie()).toEqual([]);
      expect(await session(shortToken)).toEqual(shortRow);

      // Replaying only the session token cannot opt it into sliding expiry.
      expect((await tokenOnly.call("/api/auth/get-session")).status).toBe(401);
      expect(await session(shortToken)).toEqual(shortRow);

      setSystemTime(new Date(Math.max(expiry(shortRow), new Date(longRow.createdAt).getTime() + DAY_MS) + 1_000));
      expect(await (await short.call("/api/auth/get-session")).json()).toBeNull();
      expect(await session(shortToken)).toBeNull();
      const refreshed = await long.call("/api/auth/get-session");
      expect((await refreshed.json() as { user: { id: string } }).user.id).toBe(userId);
      expect(refreshed.headers.getSetCookie()).toContainEqual(expect.stringMatching(/; Max-Age=604800/i));
      expect(expiry((await session(longToken))!)).toBe(Date.now() + 7 * DAY_MS);
    } finally {
      setSystemTime();
    }
  });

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
    expect(issued).not.toMatch(/; (?:Max-Age|Expires)=/i);
    expect((await h.admin.call("/api/auth/admin/stop-impersonating", post({}))).status).toBe(200);
    expect(h.admin.token()).toBe(administrator);
    expect(await session(administrator)).toEqual(before);
  });

  test("development password login preserves the short session through MFA rotation and trusted-device continuation", async () => {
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
    const verified = await browser.call(verifyPath, post({ code: await totpNow(secret) }));
    expect(verified.status).toBe(200);
    expect(browser.token()).not.toBe(token);
    expect(await session(browser.token())).toMatchObject({ createdAt: original.createdAt, expiresAt: original.expiresAt });
    expect(browser.jar.has(MARKER_COOKIE)).toBe(true);

    await browser.call("/api/auth/sign-out", post({}));
    const signIn = (rememberMe: boolean) => browser.call("/api/auth/sign-in/username", post({ username: "rememberadmin", password: PASSWORD, rememberMe }));
    expect(await (await signIn(false)).json()).toMatchObject({ twoFactorRedirect: true });
    expect(browser.jar.has(TOKEN_COOKIE)).toBe(false);
    await forgetUsedCodes(h.db);
    expect((await browser.call(verifyPath, post({ code: await totpNow(secret), trustDevice: true }))).status).toBe(200);
    const short = (await session(browser.token()))!;
    expect(expiry(short) - new Date(short.createdAt).getTime()).toBe(DAY_MS);
    expect(browser.jar.has(MARKER_COOKIE)).toBe(true);
    expect(browser.jar.has("better-auth.trust_device")).toBe(true);

    await browser.call("/api/auth/sign-out", post({}));
    const remembered = await signIn(true);
    await expectLogin(browser, remembered, true, "/api/auth/sign-in/username");
  });
});
