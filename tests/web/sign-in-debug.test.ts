/**
 * The sign-in's debug panel (web/src/features/auth/debug): development builds only, and its screens are the
 * server's own. After a change to them: UPDATE_DEBUG_SCREENS=1 bun test tests/web/sign-in-debug.test.ts
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { AFTERS, opOf, OUTCOMES } from "../../web/src/features/auth/debug/controls";
import { totp } from "../../web/src/features/auth/debug/accounts";
import { debugOn } from "../../web/src/features/auth/debug/link";
import { replaceMethod } from "../../web/src/features/auth/debug/replace";
import { DebugServer, PASSWORD_PATH, screen, secondFactor, type Op } from "../../web/src/features/auth/debug/server";
import { sealPosition } from "../../web/src/lib/location-envelope";
import { stepUpUi } from "../../src/security/step-up-ui";
import { saveLocationPolicy } from "../../src/security/location-policy";
import { harness, hotp } from "../security/hardening-harness";

const RECORD = new URL("../../web/src/features/auth/debug/screens.json", import.meta.url);
const source = (path: string) => Bun.file(new URL(`../../web/src/${path}`, import.meta.url)).text();
const EMAIL = "debug@harden.test";

describe("recorded screens", () => {
  const h = harness({
    MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", MFA_SMS_WEBHOOK_URL: "https://otp.test/sms",
    LOGIN_ALLOW_EMAIL_CODE: "on", LOGIN_ALLOW_SMS_CODE: "on", OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  });
  const realFetch = globalThis.fetch;
  beforeAll(async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).startsWith("https://otp.test/") ? new Response(null, { status: 204 }) : realFetch(input, init)) as typeof fetch;
    const id = await h.setup("debug");
    await h.db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = 1 WHERE id = ?').bind("01012345678", id).run();
    await h.db.prepare('INSERT INTO passkey (id, "publicKey", "userId", "credentialID", counter, "deviceType", "backedUp") VALUES (?, ?, ?, ?, 0, ?, 0)').bind("pk", "x", id, "x", "singleDevice").run();
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("are what the server sends", async () => {
    const post = async (path: string, body: unknown): Promise<any> => (await h.browser().call(path, { method: "POST", body })).json();
    const first = await post("/idp/idx/introspect", {});
    const list = await post("/idp/idx/identify", { stateHandle: first.stateHandle, identifier: EMAIL });
    const [password, passkey, sms, email] = list.remediation.value[0].ui.options.map((option: { id: string }) => option.id);
    const choose = (id: string) => post("/idp/idx/challenge", { stateHandle: list.stateHandle, authenticator: { id } });
    const send = (to: object) => post("/idp/idx/code/send", { stateHandle: list.stateHandle, ...to });
    const answers: Record<string, any> = {
      first, list,
      password: await choose(password), passkey: await choose(passkey), sms: await choose(sms), email: await choose(email),
      otp: await choose("autPasswordAppWorkPass0005"),
      smsCode: await send({ channel: "sms", last4: "5678" }), emailCode: await send({ channel: "email" }),
    };
    const env = h.env as unknown as Record<string, string>;
    env.LOGIN_ALLOW_EMAIL_CODE = env.LOGIN_ALLOW_SMS_CODE = "off";
    await h.db.prepare("DELETE FROM passkey").run();
    answers.passwordOnly = await post("/idp/idx/identify", { stateHandle: first.stateHandle, identifier: EMAIL });
    await saveLocationPolicy(h.env, { mode: "enforce", signal: "browser", networkMarginKm: 1, maxAccuracyM: 100, exemptGroups: [] } as any, h.adminId());
    await h.db.prepare("INSERT INTO location_places (id, name, latitude, longitude, radius_m, enabled, created_by, created_at, updated_at) VALUES ('p', 'Office', 37.5, 127, 300, 1, ?, ?, ?)").bind(h.adminId(), "2026-01-01", "2026-01-01").run();
    answers.location = await post("/idp/idx/introspect", {});

    const { messages } = answers.first.remediation.value[0].ui;
    const screens = Object.fromEntries(Object.entries(answers).map(([key, body]) => {
      const { name, ui: { messages: same, ...ui } } = body.remediation.value[0];
      expect(same).toEqual(messages);
      return [key, { name, ui }];
    }));
    expect(Object.fromEntries(Object.entries(screens).map(([key, { ui }]) => [key, ui.action]))).toEqual({
      first: "identify", list: "select-authenticator", password: "opaque-password", passwordOnly: "opaque-password", passkey: "passkey", sms: "send-code", email: "send-code",
      otp: "authenticator-code", smsCode: "verify-code", emailCode: "verify-code", location: "share-location",
    });
    const enrollment = await (await h.admin.call("/api/mfa/enrollment")).json() as any;
    const now = JSON.parse(JSON.stringify({
      messages, screens,
      second: stepUpUi(["passkey", "totp", "sms", "email", "duo_push", "hotp"], ["mfa_required"]),
      // As it is for somebody with nothing set up yet and nothing else to confirm first.
      enrollment: { ...enrollment, required: true, mustEnroll: true, passwordRequired: false, verification: { ...enrollment.verification, required: false } },
    }));
    if (process.env.UPDATE_DEBUG_SCREENS) await Bun.write(RECORD, `${JSON.stringify(now, null, 2)}\n`);
    expect(await Bun.file(RECORD).json()).toEqual(now);
  });
});

describe("its switch", () => {
  const page = (search: string, kept: Record<string, string>) => ({
    search,
    storage: {
      getItem: (key: string) => kept[key] ?? null,
      setItem: (key: string, value: string) => { kept[key] = value; },
      removeItem: (key: string) => { delete kept[key]; },
    },
  });

  test("lasts for the tab and is off without it", () => {
    const kept: Record<string, string> = {};
    expect(debugOn(page("", kept))).toBeFalse();
    expect(debugOn(page("?debug=2", kept))).toBeFalse();
    expect(debugOn(page("?debug=1", kept))).toBeTrue();
    expect(debugOn(page("?oq=x", kept))).toBeTrue();
    expect(debugOn(page("?debug=0", kept))).toBeFalse();
    expect(debugOn(page("", kept))).toBeFalse();
  });

  test("is reached only in a development build", async () => {
    const login = await source("features/auth/login-page.tsx");
    expect(login).toContain("const debug = import.meta.env.DEV && debugOn() ? debugLink : null");
    const uses = login.split("\n").filter((line) => /\bdebug[.?]/.test(line) && !line.trimStart().startsWith("return debug.server.signIn"));
    for (const line of uses) if (!line.includes("debug.publish({")) expect(line).toContain("import.meta.env.DEV");
    expect(login).toContain("if (!import.meta.env.DEV || !debug) return\n    debug.publish({");
    expect(await source("features/auth/debug/early.ts")).toContain("\nif (import.meta.env.DEV && debugOn()) {\n");
    expect((await source("main.tsx")).match(/^import .*/m)![0]).toBe("import './features/auth/debug/early'");
    expect(await source("main.tsx")).toContain("import.meta.env.DEV && debugOn() ? lazy(() => import('@/features/auth/debug/debug-panel')) : null");
  });
});

describe("the browser's own dialogs", () => {
  class Credentials {
    #kept = "real";
    get() { return this.#kept; }
    create() { return this.#kept; }
  }
  const locked = (writable: boolean) => Object.defineProperty(new Credentials(), "get", { configurable: false, writable, value: () => "extension" });

  test("are replaced, also when an extension locked its own", () => {
    for (const credentials of [new Credentials(), locked(true), locked(false), Object.freeze(new Credentials())]) {
      const owner = { credentials };
      for (const answer of ["first", "second"]) {
        expect(replaceMethod(owner, "credentials", "get", () => answer)).toBeTrue();
        expect(owner.credentials.get()).toBe(answer);
      }
      expect(owner.credentials.create()).toBe("real");
      expect(owner.credentials).toBeInstanceOf(Credentials);
    }
  });

  test("stay as they are when everything is locked, without an error", () => {
    const owner = Object.freeze({ credentials: locked(false) });
    expect(replaceMethod(owner, "credentials", "get", () => "panel")).toBeFalse();
    expect(owner.credentials.get()).toBe("extension");
  });
});

describe("its answers", () => {
  const PATHS: Record<Op, string> = {
    start: "/idp/idx/introspect", identify: "/idp/idx/identify", choose: "/idp/idx/challenge", password: PASSWORD_PATH, otp: PASSWORD_PATH,
    send: "/idp/idx/code/send", verify: "/idp/idx/code/verify", link: "/idp/idx/request-link", passkey: "/api/auth/passkey/verify-authentication",
    location: "/api/location/proof", federation: "/auth/federation/debug", second: "/api/auth/two-factor/verify-totp",
    "second-send": "/api/auth/two-factor/send-otp", "second-passkey": "/api/security/step-up/passkey/verify", push: "/api/mfa/duo/verify",
  };

  test("leave every request alone until something was chosen", () => {
    const server = new DebugServer();
    for (const path of [...Object.values(PATHS), "/api/auth/oauth2/continue", "/api/mfa/enrollment", "/api/admin/users"]) expect(server.answer(path, {})).toBeNull();
    expect(server.holds("/x")).toBeFalse();
    server.set({ armed: { op: "password", outcome: "wrong" } });
    expect(server.answer(PATHS.identify, {})).toBeNull();
    expect(server.answer(PASSWORD_PATH, {})).not.toBeNull();
    // A no is one answer; the next request is real again. A yes is not: the real server knows nothing of it.
    expect(server.answer(PASSWORD_PATH, {})).toBeNull();
    server.set({ armed: { op: "password", outcome: "ok" } });
    server.answer(PASSWORD_PATH, {});
    expect(server.simulated).toBeTrue();
    expect(server.answer("/api/admin/users", {})).toBeNull();
  });

  test("exist for every outcome the panel offers", () => {
    for (const [op, outcomes] of Object.entries(OUTCOMES) as [Op, [string, string][]][]) {
      const seen = new Set<string>();
      for (const [outcome] of outcomes) {
        // Only the browser's own dialogs end these.
        if (outcome === "cancel" || outcome === "blocked") continue;
        const server = new DebugServer();
        server.set({ armed: { op, outcome } });
        if (outcome === "offline") { expect(() => server.answer(PATHS[op], { otp: op === "otp" })).toThrow(); continue; }
        expect(server.answer(PATHS[op], { otp: op === "otp" })).toBeInstanceOf(Response);
        expect(server.armed).toBeNull();
        expect(seen.has(outcome)).toBeFalse();
        seen.add(outcome);
      }
    }
  });

  test("a position is encrypted for a challenge of the panel's own, and its answer comes with the second request", async () => {
    const position = { timestamp: Date.now(), coords: { latitude: 0, longitude: 0, accuracy: 10 } };
    const ask = "/api/location/challenge";
    for (const outcome of ["ok", "outside", "unavailable"]) {
      const server = new DebugServer();
      server.set({ armed: { op: "location", outcome } });
      const challenge = await server.answer(ask, {})!.json();
      expect(Date.parse(challenge.expiresAt)).toBeGreaterThan(Date.now());
      expect(await sealPosition({ position, fingerprintEventId: null, origin: "http://localhost", challenge, now: Date.now() })).toBeInstanceOf(Uint8Array);
      expect(server.armed?.outcome).toBe(outcome);
      expect((await server.answer(PATHS.location, {})!.json()).ok).toBe(outcome === "ok");
      expect(server.armed).toBeNull();
    }
    const server = new DebugServer();
    server.set({ armed: { op: "location", outcome: "limit" } });
    expect(server.answer(ask, {})!.status).toBe(429);
    expect(server.armed).toBeNull();
  });

  test("the end of a sign-in goes as chosen, once", async () => {
    for (const [after] of AFTERS) {
      const server = new DebugServer(() => undefined, () => "a=1");
      server.begin(EMAIL);
      server.set({ after });
      if (after === "offline") { expect(() => server.answer("/api/auth/oauth2/continue", {})).toThrow(); continue; }
      const first = server.answer("/api/auth/oauth2/continue", {})!;
      expect(first.status).toBe({ "app-second": 403, forbidden: 403, expired: 401, limit: 429, error: 503 }[after as string] ?? 200);
      expect(await server.answer("/api/auth/oauth2/continue", {})!.json()).toEqual({ url: "/" });
    }
    const server = new DebugServer();
    server.begin(EMAIL);
    server.set({ after: "enroll" });
    const must = async () => (await server.answer("/api/mfa/enrollment", {})!.json()).mustEnroll;
    expect(await must()).toBeTrue();
    server.answer(PATHS.second, {});
    expect(await must()).toBeFalse();
    server.set({ after: "done" });
    server.begin(EMAIL, true);
    expect(await must()).toBeTrue();
    expect(server.holds("/")).toBeTrue();
  });

  test("screens carry the account, never a real handle", () => {
    expect(screen("password", EMAIL)).toMatchObject({ stateHandle: "debug:password", identifier: EMAIL });
    expect(screen("first", EMAIL).identifier).toBeNull();
    expect(secondFactor("sms").methods.map((method) => method.key)).toEqual(["sms"]);
    expect(secondFactor().methods).toHaveLength(7);
    expect(opOf("submit", "opaque-password")).toBe("password");
    expect(opOf("second-factor:sms:send", null)).toBe("second-send");
    expect(opOf("method:totp", null)).toBeNull();
  });

  test("the authenticator app's code is the one the server expects", async () => {
    const at = 1_700_000_000_000;
    expect(await totp("JBSWY3DPEHPK3PXP", at)).toBe(await hotp(new Uint8Array([72, 101, 108, 108, 111, 33, 222, 173, 190, 239]), Math.floor(at / 30_000)));
  });
});
