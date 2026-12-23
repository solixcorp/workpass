import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../src/index";
import type { Env } from "../src/env";
import { createTestD1 } from "./test-d1";

/**
 * Inbound SCIM against the account lifecycle: a deactivation ends live
 * sessions, administrators are out of the bearer token's reach, an address
 * SCIM writes cannot receive a self-service password link, and SCIM lifts
 * only the bans it applied. Also the enable flag and token length gate.
 */

const ORIGIN = "http://127.0.0.1:8787";
const SCIM_TOKEN = "inbound-scim-token-0123456789abcdef-0123456789";
const PASSWORD = "Lifecycle-7d9Kpw9zL2xQ";
type Jar = "admin" | "user" | "anon";

describe("SCIM and the account lifecycle", () => {
  const { db } = createTestD1();
  const sent: Array<{ to?: string }> = [];
  const pending: Promise<unknown>[] = [];
  const env = {
    DB: db, AUTH_SECRET: "scim-lifecycle-secret-0123456789abcdef-0123", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", ENABLE_INBOUND_SCIM: "true", INBOUND_SCIM_BEARER_TOKEN: SCIM_TOKEN,
    INVITATION_EMAIL_WEBHOOK_URL: "https://mail.test/hook", INVITATION_EMAIL_FROM: "no-reply@solixcorp.test",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(9))),
  } as unknown as Env;
  const jars: Record<Jar, Map<string, string>> = { admin: new Map(), user: new Map(), anon: new Map() };
  const execution = { waitUntil(promise: Promise<unknown>) { pending.push(promise); }, passThroughOnException() {} } as unknown as ExecutionContext;
  let adminId = "";
  let userId = "";
  let ipCounter = 10;
  const realFetch = globalThis.fetch;

  async function call(path: string, init: { method?: string; body?: unknown; as?: Jar; headers?: Record<string, string> } = {}) {
    const jar = jars[init.as ?? "admin"];
    const headers: Record<string, string> = { "cf-connecting-ip": `203.0.113.${ipCounter++ % 250}`, ...(init.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
      method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body),
    }), env, execution);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const at = pair.indexOf("=");
      if (at <= 0) continue;
      const value = pair.slice(at + 1);
      if (value === "") jar.delete(pair.slice(0, at)); else jar.set(pair.slice(0, at), value);
    }
    while (pending.length) await Promise.all(pending.splice(0));
    return response;
  }
  const scim = (path: string, method = "GET", body?: unknown, token = SCIM_TOKEN) =>
    call(`/scim/v2${path}`, { method, body, as: "anon", headers: { Authorization: `Bearer ${token}` } });
  const signedIn = async (as: Jar) => (await (await call("/api/auth/get-session", { as })).json()) !== null;
  const banned = async (id: string) =>
    (await db.prepare('SELECT COALESCE(banned, 0) AS banned FROM "user" WHERE id = ?').bind(id).first<{ banned: number }>())!.banned;
  const sessionCount = async (id: string) =>
    (await db.prepare('SELECT COUNT(*) AS n FROM "session" WHERE "userId" = ?').bind(id).first<{ n: number }>())!.n;
  async function signInUser(email: string) {
    jars.user.clear();
    expect((await call("/api/auth/sign-in/email", { method: "POST", as: "user", body: { email, password: PASSWORD } })).status).toBe(200);
  }
  async function issueLink(id: string): Promise<string> {
    const response = await call(`/api/admin/users/${id}/activation-link`, { method: "POST", body: { sendEmail: false } });
    expect(response.status).toBe(200);
    return new URL(((await response.json()) as any).activation.activationUrl).hash.slice(1);
  }
  const inspect = (token: string) => call("/api/activation/inspect", { method: "POST", as: "anon", body: { token } });
  async function requestLink(email: string): Promise<void> {
    const intro = await (await call("/idp/idx/introspect", { method: "POST", as: "anon", body: {} })).json() as any;
    const identify = await (await call("/idp/idx/identify", { method: "POST", as: "anon", body: { identifier: email, stateHandle: intro.stateHandle } })).json() as any;
    const response = await call("/idp/idx/request-link", { method: "POST", as: "anon", body: { stateHandle: identify.stateHandle } });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ sent: true });
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    adminId = ((await (await call("/api/admin/bootstrap", {
      method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@life.test", name: "Admin", username: "lifeadmin", password: PASSWORD },
    })).json()) as any).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "lifeadmin", password: PASSWORD } })).status).toBe(200);
    const created = await call("/api/auth/admin/create-user", { method: "POST", body: { email: "ana@life.test", name: "Ana", password: PASSWORD } });
    expect(created.status).toBe(200);
    userId = ((await created.json()) as any).user.id;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).startsWith("https://mail.test/")) { sent.push(JSON.parse(String(init?.body))); return new Response("ok"); }
      return realFetch(input, init);
    }) as typeof fetch;
  });

  afterAll(() => { globalThis.fetch = realFetch; });

  test("a SCIM deactivation ends the user's live sessions (PATCH and DELETE)", async () => {
    await signInUser("ana@life.test");
    expect(await signedIn("user")).toBe(true);
    const patched = await scim(`/Users/${userId}`, "PATCH", { Operations: [{ op: "replace", path: "active", value: false }] });
    expect(patched.status).toBe(200);
    expect(await banned(userId)).toBe(1);
    expect(await sessionCount(userId)).toBe(0);
    expect(await signedIn("user")).toBe(false);

    expect((await scim(`/Users/${userId}`, "PATCH", { Operations: [{ op: "replace", path: "active", value: true }] })).status).toBe(200);
    expect(await banned(userId)).toBe(0);
    await signInUser("ana@life.test");
    expect((await scim(`/Users/${userId}`, "DELETE")).status).toBe(204);
    expect(await sessionCount(userId)).toBe(0);
    expect(await signedIn("user")).toBe(false);
    // SCIM's own deactivation is SCIM's to lift.
    expect((await scim(`/Users/${userId}`, "PATCH", { Operations: [{ op: "replace", path: "active", value: true }] })).status).toBe(200);
    expect(await banned(userId)).toBe(0);
  });

  test("any ban, not only SCIM's, ends sessions in the same statement", async () => {
    await signInUser("ana@life.test");
    await db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind(userId).run();
    expect(await sessionCount(userId)).toBe(0);
    expect(await signedIn("user")).toBe(false);
    await db.prepare('UPDATE "user" SET banned = 0 WHERE id = ?').bind(userId).run();
  });

  test("SCIM cannot lift a ban it did not apply", async () => {
    const ban = await call("/api/auth/admin/ban-user", { method: "POST", body: { userId, banReason: "policy" } });
    expect(ban.status).toBe(200);
    const put = await scim(`/Users/${userId}`, "PUT", { userName: "ana@life.test", name: { formatted: "Ana" }, emails: [{ value: "ana@life.test" }], active: true });
    expect(put.status).toBe(200);
    expect(((await put.json()) as any).active).toBe(false);
    const patch = await scim(`/Users/${userId}`, "PATCH", { Operations: [{ op: "replace", value: { active: true } }] });
    expect(((await patch.json()) as any).active).toBe(false);
    expect(await banned(userId)).toBe(1);

    // A ban re-asserted over SCIM's takes the decision away from SCIM too.
    expect((await call("/api/auth/admin/unban-user", { method: "POST", body: { userId } })).status).toBe(200);
    expect((await scim(`/Users/${userId}`, "DELETE")).status).toBe(204);
    expect((await call("/api/auth/admin/ban-user", { method: "POST", body: { userId, banReason: "taken over" } })).status).toBe(200);
    await scim(`/Users/${userId}`, "PATCH", { Operations: [{ op: "replace", path: "active", value: true }] });
    expect(await banned(userId)).toBe(1);
    expect((await call("/api/auth/admin/unban-user", { method: "POST", body: { userId } })).status).toBe(200);
  });

  test("administrator accounts are out of SCIM's reach", async () => {
    const put = await scim(`/Users/${adminId}`, "PUT", { userName: "lifeadmin", name: { formatted: "Admin" }, emails: [{ value: "attacker@evil.test" }] });
    expect(put.status).toBe(403);
    expect((await scim(`/Users/${adminId}`, "PATCH", { Operations: [{ op: "replace", path: "active", value: false }] })).status).toBe(403);
    expect((await scim(`/Users/${adminId}`, "DELETE")).status).toBe(403);
    const admin = await db.prepare('SELECT email, COALESCE(banned, 0) AS banned FROM "user" WHERE id = ?').bind(adminId).first<{ email: string; banned: number }>();
    expect(admin).toEqual({ email: "admin@life.test", banned: 0 });
    expect((await scim(`/Users/${adminId}`, "PUT", { userName: "lifeadmin", name: { formatted: "Admin Renamed" }, emails: [{ value: "admin@life.test" }], active: true })).status).toBe(403);
    expect(await db.prepare('SELECT name FROM "user" WHERE id = ?').bind(adminId).first()).toEqual({ name: "Admin" });
  });

  test("an email SCIM writes is unconfirmed: links are burned and self-service links are not mailed there", async () => {
    const oldLink = await issueLink(userId);
    expect((await inspect(oldLink)).status).toBe(200);
    await db.prepare('UPDATE "user" SET "emailVerified" = 1 WHERE id = ?').bind(userId).run();
    const put = await scim(`/Users/${userId}`, "PUT", { userName: "ana", name: { formatted: "Ana" }, emails: [{ value: "attacker@evil.test" }] });
    expect(put.status).toBe(200);
    const row = await db.prepare('SELECT email, "emailVerified" AS verified FROM "user" WHERE id = ?').bind(userId).first<{ email: string; verified: number }>();
    expect(row).toEqual({ email: "attacker@evil.test", verified: 0 });
    expect((await inspect(oldLink)).status).toBe(404);

    const before = sent.length;
    await requestLink("attacker@evil.test");
    expect(sent.length).toBe(before);
    const open = await db.prepare("SELECT COUNT(*) AS n FROM account_activation_tokens WHERE user_id = ? AND used_at IS NULL").bind(userId).first<{ n: number }>();
    expect(open!.n).toBe(0);

    // An administrator's link is the re-confirmation.
    await issueLink(userId);
    await requestLink("attacker@evil.test");
    expect(sent.length).toBe(before + 1);
    expect(sent.at(-1)!.to).toBe("attacker@evil.test");
    await scim(`/Users/${userId}`, "PUT", { userName: "ana", name: { formatted: "Ana" }, emails: [{ value: "ana@life.test" }] });
  });

  test("bans and lockdowns close open activation links", async () => {
    const link = await issueLink(userId);
    await db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind(userId).run();
    expect((await inspect(link)).status).toBe(404);
    const burned = await db.prepare("SELECT COUNT(*) AS n FROM account_activation_tokens WHERE user_id = ? AND used_at IS NULL").bind(userId).first<{ n: number }>();
    expect(burned!.n).toBe(0);
    await db.prepare('UPDATE "user" SET banned = 0 WHERE id = ?').bind(userId).run();

    // A lockdown row alone (whatever wrote it) refuses redemption too.
    const second = await issueLink(userId);
    await db.prepare(
      "INSERT INTO account_lockdowns (id, user_id, actor_user_id, source, reason, created_at, lifted_at, lifted_by) VALUES (?, ?, ?, 'admin', 'test', ?, NULL, NULL)",
    ).bind(crypto.randomUUID(), userId, adminId, new Date().toISOString()).run();
    expect((await inspect(second)).status).toBe(404);
    await db.prepare("UPDATE account_lockdowns SET lifted_at = ? WHERE user_id = ?").bind(new Date().toISOString(), userId).run();
    expect((await inspect(second)).status).toBe(200);
  });

  test("SCIM-created users get the 'user' role as a value, not an identifier", async () => {
    const created = await scim("/Users", "POST", { userName: "new@life.test", name: { formatted: "New" }, emails: [{ value: "new@life.test" }] });
    expect(created.status).toBe(201);
    const id = ((await created.json()) as any).id;
    const row = await db.prepare('SELECT role FROM "user" WHERE id = ?').bind(id).first<{ role: string }>();
    expect(row!.role).toBe("user");
  });

  test("inbound SCIM does not exist when disabled or when the token is too short", async () => {
    env.ENABLE_INBOUND_SCIM = "false";
    expect((await scim("/Users")).status).toBe(404);
    expect((await scim("/ServiceProviderConfig")).status).toBe(404);
    env.ENABLE_INBOUND_SCIM = "true";
    const short = "short-scim-token-0123456789";
    env.INBOUND_SCIM_BEARER_TOKEN = short;
    expect((await scim("/Users", "GET", undefined, short)).status).toBe(404);
    expect((await scim(`/Users/${userId}`, "DELETE", undefined, short)).status).toBe(404);
    expect(await banned(userId)).toBe(0);
    env.INBOUND_SCIM_BEARER_TOKEN = SCIM_TOKEN;
    expect((await scim("/Users")).status).toBe(200);
  });
});
