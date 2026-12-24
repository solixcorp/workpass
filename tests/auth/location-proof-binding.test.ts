/**
 * The browser location proof: every attempt is counted, refusals all look
 * alike, the edge position must not contradict the claimed place, and a proof
 * only works for the address (and account) that minted it.
 *
 * `bun test tests/auth/location-proof-binding.test.ts`
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { evaluateLocation, networkCorroborates, PROOF_ATTEMPT_LIMIT } from "../../src/security/location-policy";
import { digestVisitorId } from "../../src/security/fingerprint";
import { sealLocationProofEnvelope } from "../../src/security/location-envelope";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Proof-7d9Kpw9zL2x";
const SEOUL = { latitude: 37.5665, longitude: 126.978, country: "KR", city: "Seoul" };
const BUSAN = { latitude: 35.1796, longitude: 129.0756, country: "KR", city: "Busan" };
const SUWON = { latitude: 37.2636, longitude: 127.0286, country: "KR", city: "Suwon" };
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
    const binary = init.body instanceof Uint8Array ? init.body : undefined;
    if (init.body !== undefined) headers["Content-Type"] = binary ? "application/octet-stream" : "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body: binary ?? (init.body === undefined ? undefined : JSON.stringify(init.body)) });
    if (init.cf) Object.defineProperty(request, "cf", { value: init.cf });
    return await mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  }
  const proof = async (ip: string, cf: Record<string, unknown> | undefined, position: typeof INSIDE & { fingerprintEventId?: string } = INSIDE, cookie?: string) => {
    const init = { method: "POST", ip, cf, cookie };
    const challenge = await call("/api/location/challenge", init);
    expect(challenge.status).toBe(200);
    const { challengeId, publicKey } = await challenge.json() as { challengeId: string; publicKey: string };
    const body = await sealLocationProofEnvelope({ challengeId, serverPublicKey: publicKey, origin: ORIGIN, ...position });
    return call("/api/location/proof", { ...init, body });
  };
  const proofCookie = (response: Response) => response.headers.getSetCookie().find((value) => value.startsWith("wp_location="))?.split(";")[0] ?? "";
  const satisfied = async (ip: string, cf: Record<string, unknown>, cookie: string) =>
    ((await (await call("/api/location/status", { ip, cf, cookie })).json()) as any).satisfied as boolean;

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    const boot = await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` }, body: { email: "admin@proof.test", name: "Admin", username: "proofbind", password: PASSWORD } });
    adminId = ((await boot.json()) as any).user.id;
    const login = await call("/api/auth/sign-in/username", { method: "POST", body: { username: "proofbind", password: PASSWORD } });
    adminCookie = login.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
    expect((await call("/api/admin/location/places", { method: "POST", cookie: adminCookie, body: { name: "서울 본사", latitude: SEOUL.latitude, longitude: SEOUL.longitude, radiusM: 500, allowedCidrs: ["10.0.0.0/8"] } })).status).toBe(201);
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
    // Suwon is beyond the 30km coarse network margin but within the default 40km corroboration radius.
    expect(await (await proof("198.51.100.1", SUWON)).json()).toEqual({ ok: true });
    expect(await (await proof("198.51.100.1", BUSAN)).json()).toEqual({ ok: false, reason: "not_verified" });
  });

  test("a proof only works from the address that minted it and while the edge agrees", async () => {
    const minted = await proof("198.51.100.2", SUWON);
    const cookie = proofCookie(minted);
    expect(cookie).toContain("wp_location=");
    expect(await satisfied("198.51.100.2", SUWON, cookie)).toBe(true);
    expect(await satisfied("198.51.100.99", SUWON, cookie)).toBe(false);
    expect(await satisfied("198.51.100.2", SAN_FRANCISCO, cookie)).toBe(false);
  });

  test("a proof minted in a session belongs to that account", async () => {
    const minted = await proof("198.51.100.3", SUWON, INSIDE, adminCookie);
    const cookie = proofCookie(minted);
    const request = (userCookie: string) => {
      const value = new Request(`${ORIGIN}/`, { headers: { Cookie: userCookie, "cf-connecting-ip": "198.51.100.3" } });
      Object.defineProperty(value, "cf", { value: SUWON });
      return value;
    };
    expect((await evaluateLocation(env, { request: request(cookie), userId: adminId })).pass).toBe(true);
    expect((await evaluateLocation(env, { request: request(cookie), userId: "someone-else" })).pass).toBe(false);
  });

  test("missing request.cf fails closed for production auth origins", () => {
    const request = new Request("https://auth.corp.example/");
    expect(networkCorroborates(request, SEOUL, { authBaseUrl: "https://auth.corp.example" })).toBe(false);
    expect(networkCorroborates(request, SEOUL)).toBe(true);
  });

  test("recent hostile observations reject GPS proofs and invalidate cookies, with corporate datacenter exception", async () => {
    const addRisk = async (ip: string, reason: string) => {
      await db.prepare("INSERT INTO auth_device_observations (id, user_id, visitor_digest, network_digest, occurred_at, risk_action, risk_reasons, signals) VALUES (?, ?, ?, ?, ?, 'deny', ?, '{}')")
        .bind(crypto.randomUUID(), "risk-user", `v-${ip}`, await digestVisitorId(env, `network:${ip}`), new Date().toISOString(), JSON.stringify([reason])).run();
    };
    for (const [index, reason] of ["vpn_detected", "proxy_detected", "tampering_detected", "datacenter_ip_detected"].entries()) {
      const ip = `198.51.100.${20 + index}`;
      await addRisk(ip, reason);
      expect(await (await proof(ip, SUWON)).json()).toEqual({ ok: false, reason: "not_verified" });
      const accepted = await proof(`198.51.100.${30 + index}`, SUWON);
      const cookie = proofCookie(accepted);
      expect(cookie).toContain("wp_location=");
      // The observation is keyed to this address and invalidates its existing proof at use time.
      await addRisk(`198.51.100.${30 + index}`, reason);
      expect(await satisfied(`198.51.100.${30 + index}`, SUWON, cookie)).toBe(false);
    }
    await addRisk("10.1.2.3", "datacenter_ip_detected");
    expect(await (await proof("10.1.2.3", undefined)).json()).toEqual({ ok: true });
  });

  describe("with an event of the device check", () => {
    const originalFetch = globalThis.fetch;
    let provider: () => Response | Promise<Response>;
    let ip = 60;
    beforeAll(() => {
      Object.assign(env, { FINGERPRINT_SERVER_API_KEY: "test" });
      globalThis.fetch = (async () => provider()) as unknown as typeof fetch;
    });
    afterAll(() => { delete env.FINGERPRINT_SERVER_API_KEY; globalThis.fetch = originalFetch; });
    const event = (signals: Record<string, unknown> = {}) => Response.json({ event_id: "event-1", timestamp: Date.now(), url: `${ORIGIN}/login`,
      identification: { visitor_id: "v", confidence: { score: 0.99 } }, ...signals });
    const send = async (from = `198.51.100.${ip++}`) => (await proof(from, SUWON, { ...INSIDE, fingerprintEventId: "event-1" })).json();

    test.each([
      ["cannot be reached", () => { throw new TypeError("network"); }],
      ["takes too long", () => { throw new DOMException("timeout", "TimeoutError"); }],
      ["is down", () => new Response(null, { status: 503 })],
      ["has had too many questions", () => new Response(null, { status: 429 })],
    ] as Array<[string, () => Response]>)("a service that %s is as if none had been sent", async (_, answer) => {
      provider = answer;
      expect(await send()).toEqual({ ok: true });
      // What was seen at this address shortly before still counts.
      const seen = `198.51.100.${ip++}`;
      await db.prepare("INSERT INTO auth_device_observations (id, user_id, visitor_digest, network_digest, occurred_at, risk_action, risk_reasons, signals) VALUES (?, 'risk-user', 'v', ?, ?, 'deny', '[\"vpn_detected\"]', '{}')")
        .bind(crypto.randomUUID(), await digestVisitorId(env, `network:${seen}`), new Date().toISOString()).run();
      expect(await send(seen)).toEqual({ ok: false, reason: "not_verified" });
    });
    test("a clean one passes", async () => {
      provider = () => event();
      expect(await send()).toEqual({ ok: true });
    });
    test.each([
      ["unknown", () => new Response(null, { status: 404 })],
      ["not an answer", () => new Response("<html>")],
      ["of another id", () => event({ event_id: "event-2" })],
      ["too old", () => event({ timestamp: Date.now() - 3_600_000 })],
      ["replayed", () => event({ replayed: true })],
      ["showing a VPN", () => event({ vpn: true })],
      ["showing tampering", () => event({ tampering: true })],
    ] as Array<[string, () => Response]>)("one that is %s stays refused", async (_, answer) => {
      provider = answer;
      expect(await send()).toEqual({ ok: false, reason: "not_verified" });
    });
  });

  test("every attempt counts against the address, valid or not", async () => {
    for (let i = 0; i < PROOF_ATTEMPT_LIMIT; i += 1) {
      const body = i % 2 === 0 ? new Uint8Array([1]) : INSIDE;
      const response = await call("/api/location/proof", { method: "POST", body, ip: "198.51.100.4", cf: SUWON });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ ok: false, reason: "not_verified" });
    }
    const limited = await proof("198.51.100.4", SUWON);
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ ok: false, reason: "rate_limited" });
    expect(proofCookie(limited)).toBe("");
    expect(await (await proof("198.51.100.5", SUWON)).json()).toEqual({ ok: true });
  });
});
