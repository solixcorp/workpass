/**
 * The browser location proof: every attempt is counted, refusals all look
 * alike, the edge position must not contradict the claimed place, and a proof
 * only works for the address (and account) that minted it.
 *
 * `bun test tests/auth/location-proof-binding.test.ts`
 */

import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { evaluateLocation, PROOF_ATTEMPT_LIMIT } from "../../src/security/location-policy";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Proof-7d9Kpw9zL2x";
const SEOUL = { latitude: 37.5665, longitude: 126.978, country: "KR", city: "Seoul" };
const BUSAN = { latitude: 35.1796, longitude: 129.0756, country: "KR", city: "Busan" };
const SAN_FRANCISCO = { latitude: 37.7749, longitude: -122.4194, country: "US", city: "San Francisco" };
const INSIDE = { latitude: 37.5667, longitude: 126.9782, accuracy: 30 };

describe("location proof binding", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "proof-binding-secret-0123456789abcdef-0123", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  let adminCookie = "";
  let adminId = "";

  async function call(path: string, init: { method?: string; body?: unknown; ip?: string; cf?: Record<string, unknown>; cookie?: string; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { Origin: ORIGIN, ...(init.headers ?? {}) };
    if (init.cookie) headers.Cookie = init.cookie;
    if (init.ip) headers["cf-connecting-ip"] = init.ip;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
    if (init.cf) Object.defineProperty(request, "cf", { value: init.cf });
    return await mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  }
  const proof = (ip: string, cf: Record<string, unknown> | undefined, body: unknown = INSIDE, cookie?: string) =>
    call("/api/location/proof", { method: "POST", body, ip, cf, cookie });
  const proofCookie = (response: Response) => response.headers.getSetCookie().find((value) => value.startsWith("wp_location="))?.split(";")[0] ?? "";
  const satisfied = async (ip: string, cf: Record<string, unknown>, cookie: string) =>
    ((await (await call("/api/location/status", { ip, cf, cookie })).json()) as any).satisfied as boolean;

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    const boot = await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` }, body: { email: "admin@proof.test", name: "Admin", username: "proofbind", password: PASSWORD } });
    adminId = ((await boot.json()) as any).user.id;
    const login = await call("/api/auth/sign-in/username", { method: "POST", body: { username: "proofbind", password: PASSWORD } });
    adminCookie = login.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
    expect((await call("/api/admin/location/places", { method: "POST", cookie: adminCookie, body: { name: "서울 본사", latitude: SEOUL.latitude, longitude: SEOUL.longitude, radiusM: 500 } })).status).toBe(201);
    // Observe mode keeps the administrator signed in while the browser signal is exercised.
    expect((await call("/api/admin/location/policy", { method: "PUT", cookie: adminCookie, body: { mode: "observe", signal: "browser", networkMarginKm: 30, maxAccuracyM: 1000, exemptGroups: [] } })).status).toBe(200);
  });

  test("a browser claim the edge position contradicts is refused like any other refusal", async () => {
    const far = await proof("198.51.100.1", SAN_FRANCISCO);
    expect(far.status).toBe(200);
    expect(await far.json()).toEqual({ ok: false, reason: "not_verified" });
    // An edge that cannot place the client (anonymizing networks) corroborates nothing.
    expect(await (await proof("198.51.100.1", { country: "T1" })).json()).toEqual({ ok: false, reason: "not_verified" });
    const outside = await proof("198.51.100.1", SEOUL, { latitude: 35.18, longitude: 129.07, accuracy: 20 });
    expect(await outside.json()).toEqual({ ok: false, reason: "not_verified" });
    expect(proofCookie(far)).toBe("");
    // Same region: the claim is accepted.
    expect(await (await proof("198.51.100.1", BUSAN)).json()).toEqual({ ok: true });
  });

  test("a proof only works from the address that minted it and while the edge agrees", async () => {
    const minted = await proof("198.51.100.2", BUSAN);
    const cookie = proofCookie(minted);
    expect(cookie).toContain("wp_location=");
    expect(await satisfied("198.51.100.2", BUSAN, cookie)).toBe(true);
    expect(await satisfied("198.51.100.99", BUSAN, cookie)).toBe(false);
    expect(await satisfied("198.51.100.2", SAN_FRANCISCO, cookie)).toBe(false);
  });

  test("a proof minted in a session belongs to that account", async () => {
    const minted = await proof("198.51.100.3", BUSAN, INSIDE, adminCookie);
    const cookie = proofCookie(minted);
    const request = (userCookie: string) => {
      const value = new Request(`${ORIGIN}/`, { headers: { Cookie: userCookie, "cf-connecting-ip": "198.51.100.3" } });
      Object.defineProperty(value, "cf", { value: BUSAN });
      return value;
    };
    expect((await evaluateLocation(env, { request: request(cookie), userId: adminId })).pass).toBe(true);
    expect((await evaluateLocation(env, { request: request(cookie), userId: "someone-else" })).pass).toBe(false);
  });

  test("every attempt counts against the address, valid or not", async () => {
    for (let i = 0; i < PROOF_ATTEMPT_LIMIT; i += 1) {
      expect((await proof("198.51.100.4", BUSAN, { latitude: "x" })).status).toBe(200);
    }
    const limited = await proof("198.51.100.4", BUSAN);
    expect(limited.status).toBe(429);
    expect(proofCookie(limited)).toBe("");
    expect((await proof("198.51.100.5", BUSAN)).status).toBe(200);
  });
});
