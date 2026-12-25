import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

/** The sidebar names a registered place only when the connection is shown to be there. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2";
const SEOUL = { latitude: "37.5700", longitude: "126.9800", country: "KR", city: "Seoul", asn: 64500 };

describe("GET /api/me/place", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "place-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();

  async function call(path: string, init: { method?: string; body?: unknown; ip?: string; cf?: Record<string, unknown>; signedOut?: boolean; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { ...init.headers };
    if (!init.signedOut) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init.ip) headers["cf-connecting-ip"] = init.ip;
    if (init.method) headers.Origin = ORIGIN;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
    Object.defineProperty(request, "cf", { value: init.cf ?? SEOUL });
    const response = await mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (pair.slice(i + 1)) jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
    return response;
  }
  const placeAt = async (ip: string, cf?: Record<string, unknown>) => ((await (await call("/api/me/place", { ip, cf })).json()) as { place: string | null }).place;
  const add = async (body: Record<string, unknown>) => {
    const response = await call("/api/admin/location/places", { method: "POST", body: { latitude: 37.57, longitude: 126.98, radiusM: 500, ...body } });
    expect(response.status).toBeLessThan(300);
  };

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@place.test", name: "Admin", username: "placeadmin", password: PASSWORD },
    });
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "placeadmin", password: PASSWORD } })).status).toBe(200);
    await add({ name: "본사", allowedCidrs: ["203.0.113.0/24"] });
    await add({ name: "지점망", allowedAsns: [64999] });
    await add({ name: "좌표만 있는 곳" });
  });

  test("names the place whose network the request comes from", async () => {
    expect(await placeAt("203.0.113.10")).toBe("본사");
    expect(await placeAt("198.51.100.7", { ...SEOUL, asn: 64999 })).toBe("지점망");
  });

  test("says nothing elsewhere, not even within a place's coordinates as the edge sees them", async () => {
    expect(await placeAt("198.51.100.7")).toBeNull();
  });

  test("answers only a signed-in person", async () => {
    expect((await call("/api/me/place", { ip: "203.0.113.10", signedOut: true })).status).toBe(401);
  });
});
