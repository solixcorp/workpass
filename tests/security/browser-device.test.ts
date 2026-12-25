import { beforeAll, describe, expect, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { createAuth } from "../../src/auth/config";
import { opaqueServer } from "../../src/auth/opaque";
import { storeCredentialRecord } from "../../src/auth/opaque-routes";
import { recordSessionMfaProof, sessionSatisfiesRequireMfa } from "../../src/mfa/second-factor";
import { Hono } from "hono";
import type { Env } from "../../src/env";
import { finishFederatedLogin } from "../../src/federation/protocol-routes";
import { browserDigest, endEarlierBrowserSessions, readBrowserId, settleBrowserDevice } from "../../src/security/browser-device";
import { devicesOf, groupSessions, signOutOthers } from "../../web/src/features/security/sessions";
import type { DeviceSession } from "../../web/src/features/security/lists";
import worker from "../../src/index";
import { harness, ORIGIN, PASSWORD } from "./hardening-harness";

const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const COOKIE = "workpass-browser";
const OFFICE = "198.51.100.7";
const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
const post = (body: unknown, headers: Record<string, string> = {}) => ({ method: "POST", body, headers: { "User-Agent": UA, "CF-Connecting-IP": OFFICE, ...headers } });

type Overview = { sessions: DeviceSession[]; signedOut: Array<Record<string, unknown>>; more: boolean; others: number };

describe("which browser a sign-in came from", () => {
  const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))) });
  type Browser = ReturnType<typeof h.browser>;
  const users: Record<"avery" | "blake" | "casey" | "opaque", string> = { avery: "", blake: "", casey: "", opaque: "" };
  const email = (name: string) => `${name}@devices.test`;

  beforeAll(async () => {
    await h.setup("devicesadmin");
    const auth = createAuth(h.env);
    for (const name of ["avery", "blake", "casey"] as const) {
      users[name] = (await auth.api.createUser({ body: { email: email(name), name, password: PASSWORD, role: "user" } })).user.id;
    }
    users.opaque = (await auth.api.createUser({ body: { email: email("opaque"), name: "Opaque", role: "user" } })).user.id;
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const { server } = await opaqueServer(h.env);
    const start = await client.registerInit(PASSWORD);
    if (start instanceof Error) throw start;
    const answer = await server.registerInit(start, email("opaque"));
    if (answer instanceof Error) throw answer;
    const finish = await client.registerFinish(answer, ORIGIN, email("opaque"));
    if (finish instanceof Error) throw finish;
    await storeCredentialRecord(h.env, users.opaque, email("opaque"), Uint8Array.from(finish.record.serialize()));
  });

  /** A sign-in that keeps the browser's other cookies, as a real browser does. */
  async function signIn(browser: Browser, name: string, ip = OFFICE, headers: Record<string, string> = {}) {
    const response = await browser.call("/api/auth/sign-in/email", post({ email: email(name), password: PASSWORD }, { "CF-Connecting-IP": ip, ...headers }));
    expect(response.status).toBe(200);
    return response;
  }
  async function opaqueSignIn(browser: Browser) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const started = await browser.call("/api/opaque/auth/start", post({ username: email("opaque"), ke1: Buffer.from(ke1.serialize()).toString("base64url") }));
    expect(started.status).toBe(200);
    const { ke2, transcriptId, serverIdentity, credentialIdentifier } = await started.json() as Record<string, string>;
    const done = await client.authFinish(KE2.deserialize(config, [...Buffer.from(ke2!, "base64url")]), serverIdentity!, credentialIdentifier!);
    if (done instanceof Error) throw done;
    const finished = await browser.call("/api/opaque/auth/finish", post({ username: email("opaque"), transcriptId, ke3: Buffer.from(done.ke3.serialize()).toString("base64url"), rememberMe: true }));
    expect(finished.status).toBe(200);
    return finished;
  }
  const overview = async (browser: Browser) => (await (await browser.call("/api/security/sessions/overview", { headers: { "User-Agent": UA } })).json()) as Overview;
  const sessionsOf = async (userId: string) => (await h.db.prepare('SELECT id, token, "browserDigest" AS digest, "impersonatedBy" AS impersonatedBy FROM "session" WHERE "userId" = ? ORDER BY "createdAt"')
    .bind(userId).all<{ id: string; token: string; digest: string | null; impersonatedBy: string | null }>()).results;
  const idOf = async (browser: Browser) => (await readBrowserId(h.env, decodeURIComponent(browser.jar.get(COOKIE) ?? "")))!;

  test("the cookie is random, HttpOnly, SameSite=Lax, host-only and lasts 400 days", async () => {
    const browser = h.browser();
    const response = await signIn(browser, "casey");
    const line = response.headers.getSetCookie().find((cookie) => cookie.startsWith(`${COOKIE}=`))!;
    expect(line).toMatch(/^workpass-browser=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=34560000$/);
    expect(line).not.toMatch(/Domain=/i);
    // Signed in again, the same value comes back with a fresh lifetime.
    const value = browser.jar.get(COOKIE);
    const again = await signIn(browser, "casey");
    expect(again.headers.getSetCookie().find((cookie) => cookie.startsWith(`${COOKIE}=`))).toBe(line.replace(/=[^;]+;/, `=${value};`));
    // An ordinary request does not set it.
    expect((await browser.call("/api/auth/get-session")).headers.getSetCookie().some((cookie) => cookie.startsWith(`${COOKIE}=`))).toBe(false);
  });

  test("two browsers with the same agent at the same place are two devices", async () => {
    const [first, second] = [h.browser(), h.browser()];
    await signIn(first, "avery");
    await signIn(second, "avery");
    expect(await idOf(first)).not.toBe(await idOf(second));
    const { sessions } = await overview(first);
    expect(sessions).toHaveLength(2);
    expect(new Set(sessions.map((session) => session.label))).toEqual(new Set(["Linux PC · Chrome 131"]));
    expect(sessions.every((session) => typeof session.device === "string")).toBe(true);
    expect(sessions[0]!.device).not.toBe(sessions[1]!.device);
    const groups = groupSessions(sessions);
    expect(groups.map((group) => group.sessions.length)).toEqual([1, 1]);
    // Same name, same place: each row says more to tell them apart.
    expect(devicesOf({ sessions, signedOut: [] }).map((device) => device.twin)).toEqual([true, true]);
  });

  test("signing in again in one browser ends only that browser's earlier session of that account, and apps keep working", async () => {
    const [here, elsewhere] = [h.browser(), h.browser()];
    await signIn(here, "blake");
    await signIn(elsewhere, "blake");
    const [before, other] = await sessionsOf(users.blake);
    expect(before!.token).toBe(here.token());
    // An app signed in with the first session: a refresh token and an access token name it.
    await h.db.prepare(`INSERT INTO "oauthClient" (id, "clientId", name, "redirectUris", "tokenEndpointAuthMethod", "grantTypes", scopes, "skipConsent")
      VALUES ('device-app', 'device-app', 'Device App', '["https://app.test/cb"]', 'none', '["authorization_code","refresh_token"]', '["openid","offline_access"]', 1)`).run();
    await h.db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
      VALUES ('device-app', 'device-app', 'Device App', 'oidc', 'device-app', 1, 'admin', 'now', 'now')`).run();
    const hash = async (value: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))).toString("base64url");
    const later = new Date(Date.now() + 30 * 86_400_000).toISOString();
    await h.db.prepare(`INSERT INTO "oauthRefreshToken" (id, token, "clientId", "sessionId", "userId", "expiresAt", "createdAt", scopes)
      VALUES ('device-refresh', ?, 'device-app', ?, ?, ?, ?, '["openid","offline_access"]')`).bind(await hash("refresh-secret"), before!.id, users.blake, later, new Date().toISOString()).run();
    await h.db.prepare(`INSERT INTO "oauthAccessToken" (id, token, "clientId", "sessionId", "userId", "expiresAt", "createdAt", scopes)
      VALUES ('device-access', ?, 'device-app', ?, ?, ?, ?, '["openid"]')`).bind(await hash("access-secret"), before!.id, users.blake, later, new Date().toISOString()).run();
    // Another account signs in in the same browser in between: its session stays.
    await signIn(here, "casey");
    const casey = (await sessionsOf(users.casey)).find((session) => session.token === here.token())!;
    const notices = await h.db.prepare("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ?").bind(users.blake).first<{ n: number }>();

    await signIn(here, "blake", "203.0.113.50");
    const after = await sessionsOf(users.blake);
    expect(after).toHaveLength(2);
    // The earlier session's token is gone; its id stays, with the new sign-in's token.
    expect(after.some((session) => session.token === before!.token)).toBe(false);
    expect(after.find((session) => session.id === before!.id)!.token).toBe(here.token());
    expect(after.find((session) => session.id === other!.id)!.token).toBe(other!.token);
    expect((await sessionsOf(users.casey)).some((session) => session.id === casey.id)).toBe(true);
    // Not a security event: nobody is told.
    expect(await h.db.prepare("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ?").bind(users.blake).first()).toEqual(notices);
    // The app's tokens still name a live session and are not revoked.
    const refresh = await h.db.prepare('SELECT "sessionId", revoked FROM "oauthRefreshToken" WHERE id = ?').bind("device-refresh").first();
    expect(refresh).toEqual({ sessionId: before!.id, revoked: null });
    expect(await h.db.prepare('SELECT "sessionId", revoked FROM "oauthAccessToken" WHERE id = ?').bind("device-access").first()).toEqual({ sessionId: before!.id, revoked: null });
    // A refresh by the app works and its new token still names that session (logout and introspection find it).
    const refreshed = await worker.fetch(new Request(`${ORIGIN}/api/auth/oauth2/token`, {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "refresh-secret", client_id: "device-app" }),
    }), h.env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    expect(refreshed.status).toBe(200);
    expect(typeof ((await refreshed.json()) as { refresh_token?: unknown }).refresh_token).toBe("string");
    const rotated = await h.db.prepare('SELECT "sessionId" FROM "oauthRefreshToken" WHERE revoked IS NULL AND "clientId" = ?').bind("device-app").all<{ sessionId: string }>();
    expect(rotated.results).toEqual([{ sessionId: before!.id }]);
    // The device page lists one sign-in for this browser, at its newest place.
    const { sessions } = await overview(here);
    const mine = groupSessions(sessions).find((group) => group.current)!;
    expect(mine.sessions).toHaveLength(1);
    expect(mine.place).toBe("203.0.113.50");
    expect(mine.sessions[0]!.apps).toEqual(["Device App"]);
  });

  test("a sign-in that still owes its second factor ends nothing until the factor is in", async () => {
    const browser = h.browser();
    await opaqueSignIn(browser);
    const [first] = await sessionsOf(users.opaque);
    await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(users.opaque).run();
    try {
      const owing = await opaqueSignIn(browser);
      expect(await owing.json()).toMatchObject({ stepUpChallenge: { required: true } });
      const pending = browser.token();
      // Known password, factor not given (or the attempt abandoned): the working session stays.
      expect((await sessionsOf(users.opaque)).map((session) => session.token)).toEqual([first!.token, pending]);
      expect(await recordSessionMfaProof(h.env, pending, users.opaque, "otp")).toBe(true);
      const left = await sessionsOf(users.opaque);
      expect(left).toEqual([{ id: first!.id, token: pending, digest: first!.digest, impersonatedBy: null }]);
    } finally {
      await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 0 WHERE id = ?').bind(users.opaque).run();
    }
  });

  test("a malformed or forged cookie is replaced, and never stands for another browser", async () => {
    const owner = h.browser();
    await signIn(owner, "avery");
    const real = await idOf(owner);
    for (const forged of ["garbage", `${real}.${"A".repeat(43)}`, `${"B".repeat(43)}.${"C".repeat(43)}`]) {
      const browser = h.browser();
      browser.jar.set(COOKIE, forged);
      const response = await signIn(browser, "avery");
      const issued = response.headers.getSetCookie().find((cookie) => cookie.startsWith(`${COOKIE}=`))!;
      expect(issued).not.toContain(forged);
      const id = await idOf(browser);
      expect(id).not.toBe(real);
      const digest = (await sessionsOf(users.avery)).find((session) => session.token === browser.token())!.digest;
      expect(digest).toBe(await browserDigest(h.env, users.avery, id));
    }
    // The owner's session was not taken for any of them.
    expect((await sessionsOf(users.avery)).some((session) => session.token === owner.token())).toBe(true);
  });

  test("without the cookie a cross-site sign-in waits for the next same-site request; old sessions stay apart", async () => {
    // A SAML response comes back as a cross-site POST, which carries no SameSite=Lax cookie.
    const acs = new Hono<{ Bindings: Env }>();
    acs.use("*", async (context, next) => { await next(); await settleBrowserDevice(context); });
    acs.post("/acs", (context) => finishFederatedLogin(context, users.casey, "/", new Headers({ "Cache-Control": "no-store" }), async () => undefined));
    const browser = h.browser();
    const response = await acs.fetch(new Request(`${ORIGIN}/acs`, { method: "POST", headers: { "Sec-Fetch-Site": "cross-site", "User-Agent": UA, "CF-Connecting-IP": OFFICE } }), h.env);
    expect(response.status).toBe(302);
    expect(response.headers.getSetCookie().some((cookie) => cookie.startsWith(`${COOKIE}=`))).toBe(false);
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(";")[0]!;
      browser.jar.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
    }
    expect(browser.jar.get("workpass-browser-pending")).toBe("1");
    const waiting = (await sessionsOf(users.casey)).find((session) => session.token === browser.token())!;
    expect(waiting.digest).toBeNull();
    await browser.call("/api/auth/get-session", { headers: { "User-Agent": UA } });
    expect(browser.jar.has("workpass-browser-pending")).toBe(false);
    const settled = (await sessionsOf(users.casey)).find((session) => session.token === browser.token())!;
    expect(settled.digest).toBe(await browserDigest(h.env, users.casey, await idOf(browser)));

    // A session from before browsers were told apart: grouped as before, never with a known browser.
    const now = new Date().toISOString();
    await h.db.prepare(`INSERT INTO "session" (id, token, "userId", "createdAt", "updatedAt", "expiresAt", "ipAddress", "userAgent") VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind("legacy-casey", "legacy-casey-token", users.casey, now, now, new Date(Date.now() + 86_400_000).toISOString(), OFFICE, UA).run();
    const { sessions } = await overview(browser);
    const legacy = sessions.find((session) => session.id === "legacy-casey")!;
    expect(legacy.device).toBeNull();
    const groups = groupSessions(sessions);
    expect(groups.find((group) => group.sessions.some((session) => session.id === "legacy-casey"))!.sessions).toHaveLength(1);
  });

  test("one browser is one device wherever it signed in, with its newest place and its worst warning", async () => {
    const browser = h.browser();
    await signIn(browser, "casey", "192.0.2.1");
    await signIn(browser, "casey", "192.0.2.2");
    const devices = await (await h.admin.call(`/api/admin/users/${users.casey}/devices`)).json() as { devices: Array<{ key: string; count: number; ip: string | null }> };
    const digest = await browserDigest(h.env, users.casey, await idOf(browser));
    const mine = devices.devices.filter((device) => device.ip === "192.0.2.2" || device.ip === "192.0.2.1");
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ count: 2, ip: "192.0.2.2" });
    expect(mine[0]!.key).toMatch(/^browser:[A-Za-z0-9_-]{22}$/);
    expect(JSON.stringify(devices)).not.toContain(digest);

    const at = (id: string, city: string, level: DeviceSession["trust"]["level"], updatedAt: string): DeviceSession => ({
      id, loginId: null, os: "Linux", network: null, riskReasons: [], firstSeenAt: updatedAt, device: "same", apps: [],
      createdAt: updatedAt, updatedAt, expiresAt: null, current: false, ipAddress: null, userAgent: UA, label: "Linux Chrome",
      location: { city, region: null, country: "KR" }, trust: { level, score: 0, observedAt: null, trusted: false, canTrust: false },
    });
    const [group, ...rest] = groupSessions([at("a", "Seoul", "risky", "2026-12-01T00:00:00Z"), at("b", "Busan", "normal", "2026-12-20T00:00:00Z"), at("c", "Jeju", "review", "2026-12-10T00:00:00Z")]);
    expect(rest).toEqual([]);
    expect(group).toMatchObject({ place: "Busan, 대한민국", risk: "risky" });
    expect(group!.sessions.map((session) => session.id)).toEqual(["b", "c", "a"]);
  });

  test("an impersonation does not take the administrator's browser as the user's device", async () => {
    const before = await sessionsOf(users.avery);
    const response = await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: users.avery } });
    expect(response.status).toBe(200);
    expect(response.headers.getSetCookie().some((cookie) => cookie.startsWith(`${COOKIE}=`))).toBe(false);
    const impersonated = (await sessionsOf(users.avery)).find((session) => session.impersonatedBy)!;
    expect(impersonated.digest).toBeNull();
    expect((await sessionsOf(users.avery)).filter((session) => !session.impersonatedBy)).toEqual(before);
    expect((await h.admin.call("/api/auth/admin/stop-impersonating", { method: "POST", body: {} })).status).toBe(200);
    expect(await sessionsOf(users.avery)).toEqual(before);
  });

  test("more than 100 open sessions are all listed up to the bound, counted past it, and all others end", async () => {
    const browser = h.browser();
    const name = "many";
    const userId = (await createAuth(h.env).api.createUser({ body: { email: email(name), name, password: PASSWORD, role: "user" } })).user.id;
    await signIn(browser, name);
    const now = Date.now();
    const insert = h.db.prepare(`INSERT INTO "session" (id, token, "userId", "createdAt", "updatedAt", "expiresAt", "ipAddress", "userAgent") VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
    const rows = Array.from({ length: 1004 }, (_, index) => {
      const at = new Date(now - (index + 1) * 60_000).toISOString();
      return insert.bind(`many-${index}`, `many-token-${index}`, userId, at, at, new Date(now + 86_400_000).toISOString(), OFFICE, UA);
    });
    await h.db.batch(rows);
    let listed = await overview(browser);
    expect(listed.sessions).toHaveLength(1000);
    expect(listed).toMatchObject({ more: true, others: 1004 });
    expect(listed.sessions.some((session) => session.current)).toBe(true);
    const left = await signOutOthers(
      async () => expect((await browser.call("/api/auth/revoke-other-sessions", { method: "POST", body: {} })).status).toBe(200),
      async () => (await overview(browser)).others,
      Math.max(5, Math.ceil(listed.others / 100) + 1),
    );
    expect(left).toBe(0);
    listed = await overview(browser);
    expect(listed).toMatchObject({ more: false, others: 0 });
    expect(listed.sessions).toHaveLength(1);
  });

  test("the browser id is never in a response body or an audit row", async () => {
    const browser = h.browser();
    await signIn(browser, "avery");
    const id = await idOf(browser);
    const cookie = decodeURIComponent(browser.jar.get(COOKIE)!);
    const digest = await browserDigest(h.env, users.avery, id);
    const bodies = [
      await (await browser.call("/api/security/sessions/overview")).text(),
      await (await browser.call("/api/auth/get-session")).text(),
      await (await browser.call("/api/auth/list-sessions")).text(),
      await (await h.admin.call(`/api/admin/users/${users.avery}/devices`)).text(),
    ];
    const audit = JSON.stringify((await h.db.prepare("SELECT * FROM audit_events").all()).results);
    for (const text of [...bodies, audit]) {
      expect(text).not.toContain(id);
      expect(text).not.toContain(cookie.split(".")[1]!);
      expect(text).not.toContain(digest);
    }
    // What is stored is the digest, not the id.
    const stored = JSON.stringify((await h.db.prepare('SELECT * FROM "session"').all()).results) + JSON.stringify((await h.db.prepare("SELECT * FROM login_history").all()).results);
    expect(stored).not.toContain(id);
    expect(stored).toContain(digest);
  });

  describe("taking over an earlier session", () => {
    type Row = Record<string, unknown> & { id: string; token: string };
    const sha = async (value: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))).toString("base64url");
    const later = (ms: number) => new Date(Date.now() + ms).toISOString();
    async function account(name: string) {
      const id = (await createAuth(h.env).api.createUser({ body: { email: email(name), name, password: PASSWORD, role: "user" } })).user.id;
      return id;
    }
    const row = async (token: string) => (await h.db.prepare('SELECT * FROM "session" WHERE token = ?').bind(token).first<Row>())!;
    /** A further session of the same browser and account, written as a sign-in would leave it. */
    async function another(of: Row, id: string, at: number, expires: number) {
      await h.db.prepare(`INSERT INTO "session" (id, token, "userId", "createdAt", "updatedAt", "expiresAt", "ipAddress", "userAgent", "browserDigest")
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(id, `${id}-token`, of.userId, new Date(at).toISOString(), new Date(at).toISOString(),
        new Date(expires).toISOString(), OFFICE, UA, of.browserDigest).run();
      return row(`${id}-token`);
    }
    async function client(id: string) {
      await h.db.prepare(`INSERT OR IGNORE INTO "oauthClient" (id, "clientId", name, "redirectUris", "tokenEndpointAuthMethod", "grantTypes", scopes, "skipConsent")
        VALUES (?, ?, ?, '["https://app.test/cb"]', 'none', '["authorization_code","refresh_token"]', '["openid","offline_access"]', 1)`).bind(id, id, id).run();
    }
    async function appToken(table: "oauthAccessToken" | "oauthRefreshToken", id: string, clientId: string, session: Row, revoked: number | null = null) {
      await h.db.prepare(`INSERT INTO "${table}" (id, token, "clientId", "sessionId", "userId", "expiresAt", "createdAt", scopes, revoked)
        VALUES (?, ?, ?, ?, ?, ?, ?, '["openid"]', ?)`).bind(id, await sha(id), clientId, session.id, session.userId, later(3_600_000), new Date().toISOString(), revoked).run();
    }
    const tokenRow = (table: string, id: string) => h.db.prepare(`SELECT "sessionId", revoked FROM "${table}" WHERE id = ?`).bind(id).first<{ sessionId: string | null; revoked: unknown }>();
    /** Runs `meanwhile` between the reads of the merge and its one write. */
    async function racing<T>(meanwhile: () => Promise<unknown>, work: () => Promise<T>): Promise<T> {
      const db = h.db as unknown as { batch: D1Database["batch"] };
      const batch = db.batch;
      db.batch = (async (statements: D1PreparedStatement[]) => {
        db.batch = batch;
        await meanwhile();
        return batch.call(h.db, statements);
      }) as D1Database["batch"];
      try { return await work(); } finally { db.batch = batch; }
    }

    test("the merged session holds no proof the new sign-in did not earn", async () => {
      const userId = await account("proof");
      const browser = h.browser();
      await signIn(browser, "proof");
      const old = await row(browser.token());
      const now = Date.now();
      // What the earlier session proved: a factor, an answered challenge, a place, a bound key, an app opening's own factor.
      await h.db.batch([
        h.db.prepare("INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, 'totp')").bind(old.token, userId, new Date(now).toISOString()),
        h.db.prepare("INSERT INTO session_mfa_method_proofs (session_token, user_id, method, verified_at) VALUES (?, ?, 'totp', ?)").bind(old.token, userId, now),
        h.db.prepare(`INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method)
          VALUES (?, ?, '["new_device"]', '/x', ?, ?, ?, 'mfa_proof')`).bind(old.token, userId, new Date(now).toISOString(), later(600_000), new Date(now).toISOString()),
        h.db.prepare(`INSERT INTO session_adaptive_mfa_exemptions (session_token, user_id, reason, created_at, expires_at, source_id)
          VALUES (?, ?, 'corporate_network', ?, ?, 'office')`).bind(old.token, userId, new Date(now).toISOString(), later(86_400_000)),
        h.db.prepare(`INSERT INTO session_hardware_bindings (session_token_hash, user_id, key_thumbprint, public_key_jwk, alg, proof_token_hash, proof_expires_at, bound_at, last_refreshed_at)
          VALUES (?, ?, 'thumb', '{}', 'ES256', 'proof', ?, ?, ?)`).bind(await sha(old.token), userId, later(600_000), new Date(now).toISOString(), new Date(now).toISOString()),
        h.db.prepare("INSERT INTO session_first_factors (session_token, user_id, method, created_at) VALUES (?, ?, 'email', ?)").bind(old.token, userId, new Date(now).toISOString()),
      ]);
      const opening = (id: string, state: string, verified: string | null, expires = now + 300_000) => h.db.prepare(`INSERT INTO app_openings
        (id, session_token, user_id, subject, destination, method, delivery, state, verified_method, offered_methods, expires_at)
        VALUES (?, ?, ?, 'gateway:proof-app', '/api/gateway/proxy/proof-app/', 'GET', 'gateway', ?, ?, 'totp', ?)`).bind(id, old.token, userId, state, verified, expires);
      const ids = { checked: crypto.randomUUID(), verifiedApp: crypto.randomUUID(), openApp: crypto.randomUUID(), consent: crypto.randomUUID(), pending: crypto.randomUUID() };
      await h.db.batch([
        opening(ids.checked, "checked", "totp"), opening(ids.verifiedApp, "gateway_active", "totp", now + 30 * 86_400_000),
        opening(ids.openApp, "gateway_active", null, now + 30 * 86_400_000), opening(ids.consent, "consent", "totp"), opening(ids.pending, "pending", null),
      ]);

      // Signed in again with the password alone, not kept.
      await browser.call("/api/auth/sign-in/email", post({ email: email("proof"), password: PASSWORD, rememberMe: false }));
      const merged = await row(browser.token());
      expect(merged.id).toBe(old.id);
      expect(merged.token).not.toBe(old.token);
      for (const table of ["session_mfa_proofs", "session_mfa_method_proofs", "session_step_up_requirements", "session_adaptive_mfa_exemptions", "session_first_factors"]) {
        expect({ table, rows: (await h.db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE session_token = ?`).bind(merged.token).first<{ n: number }>())!.n }).toEqual({ table, rows: 0 });
      }
      expect(await h.db.prepare("SELECT 1 FROM session_hardware_bindings WHERE session_token_hash = ?").bind(await sha(merged.token)).first()).toBeNull();
      expect(await sessionSatisfiesRequireMfa(h.env, { user: { id: userId }, session: { token: merged.token } })).toBe(false);
      // Only the app already open without a factor of its own comes along, and not past the new expiry.
      const moved = (await h.db.prepare("SELECT id, expires_at AS expiresAt FROM app_openings WHERE session_token = ?").bind(merged.token).all<{ id: string; expiresAt: number }>()).results;
      expect(moved.map((entry) => entry.id)).toEqual([ids.openApp]);
      expect(moved[0]!.expiresAt).toBe(new Date(merged.expiresAt as string).getTime());
      // The opening the earlier factor answered cannot be finished by the new sign-in.
      const resumed = await browser.call(`/api/security/app-openings/${ids.checked}/resume`, { method: "POST", body: {} });
      expect(resumed.status).toBe(410);
    });

    test("an earlier session signed out at that moment is not taken over, and the new sign-in stays", async () => {
      const userId = await account("race");
      const browser = h.browser();
      await signIn(browser, "race");
      const old = await row(browser.token());
      const fresh = await another(old, "race-new", Date.now() + 1, Date.now() + 86_400_000);
      const ended = await racing(() => h.db.prepare('DELETE FROM "session" WHERE id = ?').bind(old.id).run(), () => endEarlierBrowserSessions(h.env, fresh.token));
      expect(ended).toBe(0);
      expect((await sessionsOf(userId)).map((session) => [session.id, session.token])).toEqual([[fresh.id, fresh.token]]);
      // The same with an app already signed in through the new session: it stays with it.
      const next = await another(fresh, "race-next", Date.now() + 2, Date.now() + 86_400_000);
      await client("race-app");
      await appToken("oauthRefreshToken", "race-next-refresh", "race-app", next);
      expect(await racing(() => h.db.prepare('DELETE FROM "session" WHERE id = ?').bind(fresh.id).run(), () => endEarlierBrowserSessions(h.env, next.token))).toBe(0);
      expect((await sessionsOf(userId)).map((session) => [session.id, session.token])).toEqual([[next.id, next.token]]);
      expect(await tokenRow("oauthRefreshToken", "race-next-refresh")).toEqual({ sessionId: next.id, revoked: null });
    });

    test("what an ending at that moment takes stays gone; revoked tokens stay revoked; expired sessions are left alone", async () => {
      const userId = await account("ending");
      const browser = h.browser();
      await signIn(browser, "ending");
      const old = await row(browser.token());
      const now = Date.now();
      const further = await another(old, "ending-further", now - 120_000, now + 86_400_000);
      const expired = await another(old, "ending-expired", now - 240_000, now - 1_000);
      const fresh = await another(old, "ending-new", now + 1, now + 86_400_000);
      await client("ending-app");
      await appToken("oauthRefreshToken", "ending-further-refresh", "ending-app", further);
      await appToken("oauthRefreshToken", "ending-revoked", "ending-app", old, now - 1_000);
      await appToken("oauthAccessToken", "ending-expired-access", "ending-app", expired);
      // The further session is signed out meanwhile: its app does not come along.
      await racing(() => h.db.prepare('DELETE FROM "session" WHERE id = ?').bind(further.id).run(), () => endEarlierBrowserSessions(h.env, fresh.token));
      const left = await sessionsOf(userId);
      expect(left.find((session) => session.id === old.id)!.token).toBe(fresh.token);
      expect(left.some((session) => session.id === fresh.id || session.id === further.id)).toBe(false);
      expect(await tokenRow("oauthRefreshToken", "ending-further-refresh")).toEqual({ sessionId: null, revoked: null });
      expect(await tokenRow("oauthRefreshToken", "ending-revoked")).toEqual({ sessionId: old.id, revoked: now - 1_000 });
      // An expired session is not removed (its app tokens would lose the session that makes them inactive) nor handed on.
      expect(left.some((session) => session.id === expired.id)).toBe(true);
      expect(await tokenRow("oauthAccessToken", "ending-expired-access")).toEqual({ sessionId: expired.id, revoked: null });

      // Signed out everywhere, or banned, at that moment: nothing comes back.
      for (const ending of ['DELETE FROM "session" WHERE "userId" = ?', 'UPDATE "user" SET banned = 1 WHERE id = ?']) {
        const merged = await row(fresh.token);
        const next = await another(merged, `ending-${ending.length}`, Date.now() + 5, Date.now() + 86_400_000);
        await racing(() => h.db.prepare(ending).bind(userId).run(), () => endEarlierBrowserSessions(h.env, next.token));
        expect((await sessionsOf(userId)).filter((session) => session.id !== expired.id)).toEqual([]);
        if (ending.startsWith("DELETE")) {
          await signIn(browser, "ending");
          fresh.token = browser.token();
        }
      }
    });

    test("a sign-in that owes a factor no challenge asks for yet ends nothing", async () => {
      const userId = await account("owing");
      const browser = h.browser();
      await signIn(browser, "owing");
      const old = await row(browser.token());
      // The account now has a hardware token: the password alone no longer completes a sign-in.
      await h.db.prepare("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, counter, created_at) VALUES (?, ?, 'key', 'JBSWY3DPEHPK3PXP', 0, ?)")
        .bind(crypto.randomUUID(), userId, new Date().toISOString()).run();
      const owing = await another(old, "owing-new", Date.now() + 1, Date.now() + 86_400_000);
      expect(await h.db.prepare("SELECT 1 FROM session_step_up_requirements WHERE session_token = ?").bind(owing.token).first()).toBeNull();
      expect(await endEarlierBrowserSessions(h.env, owing.token)).toBe(0);
      expect((await sessionsOf(userId)).map((session) => [session.id, session.token])).toEqual([[old.id, old.token], [owing.id, owing.token]]);
      // Through the sign-in itself as well.
      const again = await browser.call("/api/auth/sign-in/email", post({ email: email("owing"), password: PASSWORD }));
      expect(again.status).toBe(200);
      expect(await h.db.prepare("SELECT 1 FROM session_step_up_requirements WHERE session_token = ?").bind(browser.token()).first()).toBeNull();
      expect((await sessionsOf(userId)).map((session) => session.token)).toEqual([old.token, owing.token, browser.token()]);
      // Once the factor is in, the earlier session is taken over.
      await h.db.prepare(`INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at)
        VALUES (?, ?, '["mfa_enrolled"]', '/x', ?, ?)`).bind(owing.token, userId, new Date().toISOString(), later(600_000)).run();
      expect(await recordSessionMfaProof(h.env, owing.token, userId, "hotp")).toBe(true);
      expect((await sessionsOf(userId)).find((session) => session.id === old.id)!.token).toBe(owing.token);
    });

    test("a browser cookie copied from someone else's browser joins no other account; the same account's session there is taken over", async () => {
      const [mallory, victim] = [await account("mallory"), await account("victim")];
      const theirs = h.browser();
      await signIn(theirs, "mallory");
      const malloryBefore = await sessionsOf(mallory);
      const planted = h.browser();
      planted.jar.set(COOKIE, theirs.jar.get(COOKIE)!);
      await signIn(planted, "victim");
      await signIn(planted, "victim");
      expect(await sessionsOf(mallory)).toEqual(malloryBefore);
      const victimSessions = await sessionsOf(victim);
      expect(victimSessions).toHaveLength(1);
      expect(malloryBefore.some((session) => session.digest === victimSessions[0]!.digest)).toBe(false);
      // What remains: a session of the victim's own account in the browser the cookie came from
      // (signed in there with the victim's password and factor) is taken over by the victim's next sign-in.
      await signIn(theirs, "victim");
      const there = theirs.token();
      await signIn(planted, "victim");
      expect((await sessionsOf(victim)).some((session) => session.token === there)).toBe(false);
      expect(await sessionsOf(mallory)).toEqual(malloryBefore);
    });

    test("a short sign-in stays short after taking over a kept one, and a kept one stays kept", async () => {
      await account("lifetime");
      const browser = h.browser();
      const keep = () => browser.call("/api/auth/sign-in/email", post({ email: email("lifetime"), password: PASSWORD, rememberMe: true }));
      await keep();
      const kept = await row(browser.token());
      const span = (session: Row) => new Date(session.expiresAt as string).getTime() - new Date(session.createdAt as string).getTime();
      expect(span(kept)).toBeGreaterThan(86_400_000);
      await browser.call("/api/auth/sign-in/email", post({ email: email("lifetime"), password: PASSWORD, rememberMe: false }));
      const short = await row(browser.token());
      expect(short.id).toBe(kept.id);
      expect(span(short)).toBe(86_400_000);
      expect(new Date(short.createdAt as string).getTime()).toBeGreaterThan(new Date(kept.createdAt as string).getTime());
      await browser.call("/api/auth/get-session", { headers: { "User-Agent": UA } });
      expect((await row(browser.token())).expiresAt).toBe(short.expiresAt);
      await keep();
      const keptAgain = await row(browser.token());
      expect(keptAgain.id).toBe(kept.id);
      expect(span(keptAgain)).toBe(span(kept));
    });

    test("a failure while taking over never fails the sign-in and logs no cookie", async () => {
      const userId = await account("failing");
      const browser = h.browser();
      await signIn(browser, "failing");
      const old = await row(browser.token());
      const cookie = decodeURIComponent(browser.jar.get(COOKIE)!);
      const db = h.db as unknown as { prepare: D1Database["prepare"] };
      const prepare = db.prepare;
      db.prepare = ((sql: string) => {
        if (sql.includes('"browserDigest" = ? AND token != ?')) throw new Error(`database unavailable ${cookie}`);
        return prepare.call(h.db, sql);
      }) as D1Database["prepare"];
      const logged: unknown[] = [];
      const originals = { warn: console.warn, error: console.error, log: console.log, info: console.info };
      for (const level of Object.keys(originals) as Array<keyof typeof originals>) console[level] = (...args: unknown[]) => { logged.push(args); };
      let response: Response;
      try {
        response = await browser.call("/api/auth/sign-in/email", post({ email: email("failing"), password: PASSWORD }));
      } finally {
        db.prepare = prepare;
        Object.assign(console, originals);
      }
      expect(response.status).toBe(200);
      expect((await sessionsOf(userId)).map((session) => session.token)).toEqual([old.token, browser.token()]);
      const text = JSON.stringify(logged) + await response.text() + JSON.stringify((await h.db.prepare("SELECT * FROM audit_events").all()).results);
      expect(text).not.toContain(cookie.split(".")[0]!);
      expect(text).not.toContain(cookie.split(".")[1]!);
    });
  });
});
