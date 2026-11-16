import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { hashSessionToken } from "../../src/users/login-history";
import { createTestD1 } from "../test-d1";

test("session locations follow their own sign-in even with missing IPs and old history", async () => {
  const { db } = createTestD1();
  const origin = "http://127.0.0.1:8787";
  const env = {
    DB: db, AUTH_SECRET: "session-location-secret-0123456789abcdef",
    AUTH_BASE_URL: origin, ENABLE_MIGRATIONS: "true",
    MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true",
    ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  async function call(path: string, method = "GET", body?: unknown, extra: Record<string, string> = {}) {
    const headers: Record<string, string> = { ...extra };
    if (jar.size) headers.Cookie = [...jar].map(([key, value]) => `${key}=${value}`).join("; ");
    if (method !== "GET") headers.Origin = origin;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await worker.fetch(new Request(origin + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    }), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!;
      const separator = pair.indexOf("=");
      if (separator > 0) jar.set(pair.slice(0, separator), pair.slice(separator + 1));
    }
    return response;
  }
  expect((await call("/_internal/migrate", "POST", undefined, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
  const bootstrap = await call("/api/admin/bootstrap", "POST", {
    email: "admin@location.test", name: "Admin", username: "locationadmin", password: "Detail-7d9Kpw9zL2xQ",
  }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` });
  expect(bootstrap.status).toBe(201);
  const { user } = await bootstrap.json() as { user: { id: string } };
  expect((await call("/api/auth/sign-in/username", "POST", {
    username: "locationadmin", password: "Detail-7d9Kpw9zL2xQ",
  })).status).toBe(200);

  const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0";
  const createdAt = "2026-01-01T00:00:00.000Z";
  const expiresAt = new Date(Date.now() + 86400000).toISOString();
  for (const [id, ip, agent] of [
    ["null-ip", null, ua], ["empty-ip", "", null], ["same-ip", "192.0.2.10", ua],
    ["unlinked", null, ua], ["no-geo", null, ua],
  ] as const) {
    await db.prepare(`INSERT INTO "session" (id, token, "userId", "createdAt", "updatedAt", "expiresAt", "ipAddress", "userAgent")
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(id, `${id}-token`, user.id, createdAt, createdAt, expiresAt, ip, agent).run();
  }
  for (const [id, ip, city] of [
    ["null-ip", "192.0.2.20", "Seoul"], ["empty-ip", "2001:db8::1", "Busan"],
    ["same-ip", "192.0.2.10", "Incheon"], ["no-geo", "192.0.2.30", null],
  ] as const) {
    await db.prepare(`INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, city, country, session_token_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(`history-${id}`, user.id, createdAt, ip, ua, city, city ? "KR" : null, await hashSessionToken(`${id}-token`)).run();
  }
  // A newer sign-in with the same IP and agent must not replace the linked
  // location. More than 100 newer events must not hide an active session.
  await db.batch(Array.from({ length: 105 }, (_, index) => db.prepare(
    `INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, city, country)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(`noise-${index}`, user.id, "2099-01-01T00:00:00.000Z", "192.0.2.10", ua, "Other city", "US")));

  const response = await call("/api/security/sessions/overview");
  expect(response.status).toBe(200);
  type Entry = { id: string; ipAddress: string | null; userAgent: string | null; location: { city: string | null; region: string | null; country: string | null } | null };
  const { sessions } = await response.json() as { sessions: Entry[] };
  const byId = new Map(sessions.map((entry) => [entry.id, entry]));
  expect(byId.get("null-ip")).toMatchObject({ ipAddress: "192.0.2.20", location: { city: "Seoul", country: "KR" } });
  expect(byId.get("empty-ip")).toMatchObject({ ipAddress: "2001:db8::1", userAgent: ua, location: { city: "Busan", country: "KR" } });
  expect(byId.get("same-ip")).toMatchObject({ ipAddress: "192.0.2.10", location: { city: "Incheon", country: "KR" } });
  expect(byId.get("unlinked")).toMatchObject({ ipAddress: null, location: null });
  expect(byId.get("no-geo")).toMatchObject({ ipAddress: "192.0.2.30", location: { city: null, country: null } });
});
