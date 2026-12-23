/**
 * The whole worker over an in-memory D1, migrated and bootstrapped with one
 * administrator, plus a cookie jar. Shared by the OAuth/OIDC hardening tests.
 */

import { expect } from "bun:test";
import mod from "../../src/index";
import { createTestD1 } from "../test-d1";
import type { Env } from "../../src/env";

export const ORIGIN = "http://127.0.0.1:8787";
export const PASSWORD = "Activity-7d9Kpw9zL2";

export async function startApp(extra: Record<string, string> = {}) {
  const { db, sqlite } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "activity-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    ...extra,
  } as unknown as Env;
  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const jar = new Map<string, string>();
  const absorb = (response: Response) => {
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!;
      const i = pair.indexOf("=");
      if (i > 0) {
        if (pair.slice(i + 1)) jar.set(pair.slice(0, i), pair.slice(i + 1));
        else jar.delete(pair.slice(0, i));
      }
    }
    return response;
  };
  async function call(path: string, body?: unknown, extraHeaders: Record<string, string> = {}, method?: string) {
    const headers: Record<string, string> = { ...extraHeaders };
    if (jar.size && !headers.Cookie) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (body !== undefined) {
      headers.Origin ??= ORIGIN;
      headers["Content-Type"] ??= "application/json";
    }
    return absorb(await mod.fetch(new Request(new URL(path, ORIGIN), {
      method: method ?? (body === undefined ? "GET" : "POST"), headers, redirect: "manual",
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    }), env, ctx));
  }
  expect((await call("/_internal/migrate", {}, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
  expect((await call("/api/admin/bootstrap", { email: "admin@handoff.test", name: "Admin", username: "handoff", password: PASSWORD }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` })).status).toBe(201);
  expect((await call("/api/auth/sign-in/username", { username: "handoff", password: PASSWORD })).status).toBe(200);
  const adminId = (sqlite.query('SELECT id FROM "user" WHERE username = ?').get("handoff") as { id: string }).id;

  /** A registered OIDC client with an application bound to it. */
  async function makeApp(slug: string, redirect: string, client: Record<string, unknown> = {}, name = slug) {
    const response = await call("/api/admin/oidc-clients", { name: slug, applicationType: "web", redirectUris: [redirect], ...client });
    expect(response.status).toBeLessThan(300);
    const created = await response.json() as { client: { clientId: string }; clientSecret: string | null };
    sqlite.query('UPDATE "oauthClient" SET disabled = 0 WHERE clientId = ?').run(created.client.clientId);
    expect((await call("/api/admin/applications", { slug, name, protocol: "oidc", binding: created.client.clientId })).status).toBeLessThan(300);
    sqlite.query("UPDATE applications SET enabled = 1 WHERE protocol = 'oidc' AND binding = ?").run(created.client.clientId);
    return { clientId: created.client.clientId, clientSecret: created.clientSecret ?? undefined };
  }

  return { env, sqlite, jar, call, adminId, makeApp };
}
