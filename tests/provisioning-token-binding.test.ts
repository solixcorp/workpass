import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../src/index";
import type { Env } from "../src/env";
import { sealString, unsealString } from "../src/crypto/sealed";
import { createTestD1 } from "./test-d1";

/**
 * A stored provisioning bearer token can only reach the server it was
 * entered for: moving the target to another origin needs a fresh token, and
 * the sealed envelope is bound to the origin. Rows sealed before the binding
 * still open and are upgraded on use.
 */

const ORIGIN = "http://127.0.0.1:8787";
const TOKEN = "secret-provisioning-token-binding-1234";
const PATH = "/api/admin/applications/bound/provisioning";

describe("provisioning token origin binding", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "provisioning-binding-secret-0123456789abcdef", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(9))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  async function call(url: string, method = "GET", body?: unknown) {
    const headers: Record<string, string> = {};
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (method !== "GET") headers.Origin = ORIGIN;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (url === "/_internal/migrate") headers.Authorization = `Bearer ${env.MIGRATION_TOKEN}`;
    if (url === "/api/admin/bootstrap") headers.Authorization = `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`;
    const response = await mod.fetch(new Request(`${ORIGIN}${url}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) { const [pair] = cookie.split(";"); const index = pair!.indexOf("="); if (index > 0) jar.set(pair!.slice(0, index), pair!.slice(index + 1)); }
    return response;
  }
  const stored = () => db.prepare("SELECT base_url, sealed_token FROM app_provisioning_targets WHERE slug = 'bound'").first<{ base_url: string; sealed_token: string }>();
  async function capturedAuthorization(): Promise<{ url: string; authorization: string | null }> {
    const original = globalThis.fetch;
    let seen = { url: "", authorization: null as string | null };
    try {
      globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
        seen = { url: String(url), authorization: new Headers(init?.headers).get("Authorization") };
        return new Response("{}", { status: 200 });
      }) as typeof fetch;
      await call(`${PATH}/test`, "POST");
    } finally { globalThis.fetch = original; }
    return seen;
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", "POST")).status).toBe(200);
    expect((await call("/api/admin/bootstrap", "POST", { email: "b@example.test", name: "Admin", username: "bindadmin", password: "Binding-7d9Kpw9zL2xQ" })).status).toBe(201);
    expect((await call("/api/auth/sign-in/username", "POST", { username: "bindadmin", password: "Binding-7d9Kpw9zL2xQ" })).status).toBe(200);
    await db.prepare("INSERT INTO applications (id, slug, name, protocol, launch_url, enabled, created_by, created_at, updated_at) VALUES ('bound-app', 'bound', 'Bound', 'bookmark', 'https://bound.test', 1, 'admin', '2026', '2026')").run();
  });

  test("repointing to another origin without a new token is refused", async () => {
    expect((await call(PATH, "PUT", { baseUrl: "https://scim.good.test/v2", bearerToken: TOKEN, enabled: true })).status).toBe(200);
    const refused = await call(PATH, "PUT", { baseUrl: "https://attacker.test/v2", enabled: true });
    expect(refused.status).toBe(400);
    expect((await stored())!.base_url).toBe("https://scim.good.test/v2");
    // Same origin, new path: the token carries over.
    expect((await call(PATH, "PUT", { baseUrl: "https://scim.good.test/scim/v2", enabled: true })).status).toBe(200);
    expect(await capturedAuthorization()).toEqual({ url: "https://scim.good.test/scim/v2/ServiceProviderConfig", authorization: `Bearer ${TOKEN}` });
    // A new origin with its own token is fine.
    expect((await call(PATH, "PUT", { baseUrl: "https://scim.other.test/v2", bearerToken: "other-token-0123456789", enabled: true })).status).toBe(200);
    expect((await capturedAuthorization()).authorization).toBe("Bearer other-token-0123456789");
  });

  test("the envelope is bound to the origin", async () => {
    expect((await call(PATH, "PUT", { baseUrl: "https://scim.good.test/v2", bearerToken: TOKEN, enabled: true })).status).toBe(200);
    const row = (await stored())!;
    expect(await unsealString(env, row.sealed_token, "provisioning:bound:https://scim.good.test")).toBe(TOKEN);
    await expect(unsealString(env, row.sealed_token, "provisioning:bound")).rejects.toThrow();
    // Rewriting the URL behind the route does not make the token usable elsewhere.
    await db.prepare("UPDATE app_provisioning_targets SET base_url = 'https://attacker.test/v2' WHERE slug = 'bound'").run();
    const seen = await capturedAuthorization();
    expect(seen.authorization).toBeNull();
    await db.prepare("UPDATE app_provisioning_targets SET base_url = 'https://scim.good.test/v2' WHERE slug = 'bound'").run();
  });

  test("legacy rows sealed without the origin still open and are re-sealed", async () => {
    const legacy = await sealString(env, TOKEN, "provisioning:bound");
    await db.prepare("UPDATE app_provisioning_targets SET sealed_token = ? WHERE slug = 'bound'").bind(legacy).run();
    expect((await capturedAuthorization()).authorization).toBe(`Bearer ${TOKEN}`);
    const row = (await stored())!;
    expect(row.sealed_token).not.toBe(legacy);
    expect(await unsealString(env, row.sealed_token, "provisioning:bound:https://scim.good.test")).toBe(TOKEN);
  });
});
