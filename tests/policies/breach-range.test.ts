/**
 * Breached-password and strength rules under OPAQUE: the server never sees
 * the password, so the policy toggles have to run in the browser. These tests
 * drive the browser libraries (web/src/lib/*) against the real Worker route
 * GET /api/password/breach-range/:prefix with the upstream HIBP API stubbed.
 *
 * `bun test tests/policies/breach-range.test.ts`
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { findOpenActivation, issueActivationLink } from "../../src/security/account-activation";
import { estimateStrength as serverStrength } from "../../src/policies/password";
import { estimateStrength as browserStrength, PASSWORD_REFUSAL, policyProblem } from "../../web/src/lib/password-policy";
import { activateAccount, checkActivationPassword, type ActivationUi, type PasswordRules } from "../../web/src/lib/activation";
import { newPasswordProblem, passwordProblem, registerNewPassword } from "../../web/src/lib/password-change";

const ORIGIN = "http://127.0.0.1:8787";
const BREACHED = "Spring-Garden-2024!";
const CLEAN = "Quiet-Lantern-Orbit-58";

async function sha1(text: string) {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

describe("breach range proxy and browser password rules", () => {
  const { db } = createTestD1();
  const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(5)));
  const env = { DB: db, AUTH_SECRET: "breach-range-secret-0123456789abcdef-0123", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: key, OPAQUE_MASTER_KEY: key } as unknown as Env;
  const realFetch = globalThis.fetch;
  let cookie = "";
  let adminId = "";
  let browserIp = "198.51.100.7";
  let upstreamDown = false;
  const upstream: Array<{ url: string; headers: Headers }> = [];
  const workerCalls: string[] = [];

  /** The Worker: same-origin paths as a browser would send them (cookie, Origin on writes). */
  async function worker(path: string, init: RequestInit = {}, withCookie = true) {
    const headers = new Headers(init.headers);
    if (withCookie && cookie && !headers.has("Cookie")) headers.set("Cookie", cookie);
    if (init.method && init.method !== "GET") headers.set("Origin", ORIGIN);
    if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", browserIp);
    workerCalls.push(path);
    return mod.fetch(new Request(`${ORIGIN}${path}`, { ...init, headers }), env,
      { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
  }

  beforeAll(async () => {
    const breachedSuffix = (await sha1(BREACHED)).slice(5);
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
        upstream.push({ url, headers: new Headers(init?.headers) });
        if (upstreamDown) return new Response("down", { status: 503 });
        // A padded range: real entries plus zero-count padding, including one for the clean password.
        const cleanSuffix = (await sha1(CLEAN)).slice(5);
        return new Response(`0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n${breachedSuffix}:52\r\n${cleanSuffix}:0\r\n`, { status: 200 });
      }
      if (url.startsWith("/")) return worker(url, init);
      throw new Error(`unexpected fetch ${url}`);
    }) as typeof fetch;

    const migrate = await worker("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } });
    expect(migrate.status).toBe(200);
    const boot = await worker("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "admin@breach.test", username: "breachadmin", name: "Admin", password: "Initial-password-9X!" }) });
    expect(boot.status).toBe(201);
    adminId = (await boot.json() as { user: { id: string } }).user.id;
    const login = await worker("/api/auth/sign-in/username", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "breachadmin", password: "Initial-password-9X!" }) });
    expect(login.status).toBe(200);
    cookie = login.headers.getSetCookie().map((v) => v.split(";")[0]).join("; ");
  });

  afterAll(() => {
    globalThis.fetch = realFetch;
  });

  test("the route validates the prefix, requires a session or a live activation link, and pads upstream", async () => {
    browserIp = "198.51.100.10";
    expect((await worker("/api/password/breach-range/XYZ12")).status).toBe(400);
    expect((await worker("/api/password/breach-range/ABCDE", {}, false)).status).toBe(401);
    expect((await worker("/api/password/breach-range/ABCDE", { headers: { "X-Activation-Token": "x".repeat(43) } }, false)).status).toBe(401);

    const ok = await worker("/api/password/breach-range/abcde");
    expect(ok.status).toBe(200);
    expect(ok.headers.get("Cache-Control")).toBe("private, max-age=300");
    const last = upstream.at(-1)!;
    expect(last.url).toBe("https://api.pwnedpasswords.com/range/ABCDE");
    expect(last.headers.get("Add-Padding")).toBe("true");

    const link = await issueActivationLink({ env, userId: adminId, actorUserId: adminId });
    expect((await worker("/api/password/breach-range/ABCDE", { headers: { "X-Activation-Token": link.token } }, false)).status).toBe(200);
  });

  test("the route is rate limited per address and fails closed when upstream is down", async () => {
    browserIp = "198.51.100.11";
    const statuses: number[] = [];
    for (let i = 0; i < 21; i += 1) statuses.push((await worker("/api/password/breach-range/ABCDE")).status);
    expect(statuses.slice(0, 20).every((status) => status === 200)).toBe(true);
    expect(statuses[20]).toBe(429);

    browserIp = "198.51.100.12";
    upstreamDown = true;
    try {
      expect((await worker("/api/password/breach-range/ABCDE")).status).toBe(502);
      expect(await policyProblem(CLEAN, { checkHibp: true })).toBe(PASSWORD_REFUSAL.unchecked);
    } finally {
      upstreamDown = false;
    }
  });

  test("password change refuses a breached password before any OPAQUE message is sent", async () => {
    browserIp = "198.51.100.13";
    const rules: PasswordRules = { minLength: 12, minUpper: 1, minLower: 1, minDigit: 1, minSymbol: 0, symbolSet: "!@#", checkHibp: true };
    const session = { rules, email: "admin@breach.test" };
    expect(await newPasswordProblem(session, BREACHED)).toBe(PASSWORD_REFUSAL.breached);
    // A zero-count padding entry is not a breach.
    expect(await newPasswordProblem(session, CLEAN)).toBeNull();
    // With the toggle off nothing is looked up.
    const before = upstream.length;
    expect(await newPasswordProblem({ ...session, rules: { ...rules, checkHibp: false } }, BREACHED)).toBeNull();
    expect(upstream.length).toBe(before);

    workerCalls.length = 0;
    expect(await registerNewPassword(session, BREACHED)).toBe("unavailable");
    expect(workerCalls.some((path) => path.startsWith("/api/me/password/register"))).toBe(false);
  });

  test("activation refuses a breached password and leaves the link usable", async () => {
    browserIp = "198.51.100.14";
    const link = await issueActivationLink({ env, userId: adminId, actorUserId: adminId });
    const inspect = await worker("/api/activation/inspect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: link.token }) }, false);
    const ui = (await inspect.json() as { ui: ActivationUi }).ui;
    const rules = { ...ui.rules, checkHibp: true };
    // Without a session cookie: the link alone authorizes the lookup.
    const savedCookie = cookie;
    cookie = "";
    try {
      expect(await checkActivationPassword(link.token, BREACHED, { ...ui, rules })).toBe(PASSWORD_REFUSAL.breached);
      workerCalls.length = 0;
      expect(await activateAccount(link.token, BREACHED, rules)).toBe("breached");
      expect(workerCalls.some((path) => path.startsWith("/api/activation/register"))).toBe(false);
      expect(await findOpenActivation(env, link.token)).not.toBeNull();
    } finally {
      cookie = savedCookie;
    }
  });

  test("the strength rule mirrors the server estimator and is enforced", async () => {
    const samples = ["password", "P@ssw0rd", "aaaaaaaaaaaa", "abcd1234ABCD", "qwertyuiop12", "Tr0ub4dor&3",
      "correct horse battery staple", "Quiet-Lantern-Orbit-58", "1qaz2wsx3edc", "zzzzZZZZ9999!!!!", "", "x", "Ab1!"];
    for (let i = 0; i < 200; i += 1) {
      const bytes = crypto.getRandomValues(new Uint8Array(4 + (i % 20)));
      samples.push(Array.from(bytes, (b) => String.fromCharCode(33 + (b % 94))).join(""));
    }
    for (const sample of samples) expect([sample, browserStrength(sample)]).toEqual([sample, serverStrength(sample)]);

    const rules: PasswordRules = { minLength: 8, minUpper: 0, minLower: 0, minDigit: 0, minSymbol: 0, symbolSet: "!", checkHibp: false, checkStrength: true, minScore: 3 };
    expect(passwordProblem("aaaaaaaa1234", rules)).toBe(PASSWORD_REFUSAL.weak);
    expect(passwordProblem("Quiet-Lantern-Orbit-58", rules)).toBeNull();
    expect(await registerNewPassword({ rules, email: "admin@breach.test" }, "aaaaaaaa1234")).toBe("unavailable");
    expect(await activateAccount("t".repeat(43), "aaaaaaaa1234", rules)).toBe("weak");
  });
});
