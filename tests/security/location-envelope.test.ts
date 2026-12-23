import { beforeAll, describe, expect, spyOn, test } from "bun:test";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import worker from "../../src/index";
import {
  issueLocationProofChallenge, LOCATION_CHALLENGE_TTL_MS, openLocationProofEnvelope, sealLocationProofEnvelope,
} from "../../src/security/location-envelope";
import { cleanupFingerprintData } from "../../src/security/fingerprint-retention";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const IP = "198.51.100.10";
const PASSWORD = "Envelope-7d9Kpw9zL2x";
const INSIDE = { latitude: 37.5665, longitude: 126.978, accuracy: 20 };
const REJECTED = { ok: false, reason: "not_verified" };

type Challenge = { challengeId: string; publicKey: string; expiresAt: string };
type ProofOverrides = Partial<Parameters<typeof sealLocationProofEnvelope>[0]>;
type RequestOptions = { ip?: string; cookie?: string; origin?: string | null; env?: Partial<Env>; headers?: HeadersInit };

function encoded(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decoded(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (byte) => byte.charCodeAt(0));
}

function seal(challenge: Challenge, overrides: ProofOverrides = {}) {
  return sealLocationProofEnvelope({ challengeId: challenge.challengeId, serverPublicKey: challenge.publicKey, origin: ORIGIN, ...INSIDE, ...overrides });
}

// Independent encoder for authenticating malformed frames and checking the WPL1 wire contract.
async function sealTestFrame(challenge: Challenge, options: { edit?: (frame: DataView) => void; aadOrigin?: string; frameBytes?: number } = {}) {
  const { edit, aadOrigin = ORIGIN, frameBytes = 80 } = options;
  const frame = new Uint8Array(frameBytes);
  const view = new DataView(frame.buffer);
  view.setUint32(0, 0x57504c01);
  const now = Date.now();
  view.setFloat64(5, now);
  view.setFloat64(13, now);
  view.setFloat64(21, INSIDE.latitude);
  view.setFloat64(29, INSIDE.longitude);
  view.setFloat64(37, INSIDE.accuracy);
  for (const offset of [45, 49, 53, 57]) view.setFloat32(offset, NaN);
  view.setUint8(63, 16);
  crypto.getRandomValues(frame.subarray(64));
  edit?.(view);

  const ecdh = { name: "ECDH", namedCurve: "P-256" };
  const keys = await crypto.subtle.generateKey(ecdh, true, ["deriveBits"]);
  const clientRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));
  const serverRaw = decoded(challenge.publicKey);
  const server = await crypto.subtle.importKey("raw", serverRaw, ecdh, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: server }, keys.privateKey, 256);
  const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const salt = decoded(challenge.challengeId);
  const label = new TextEncoder().encode(`workpass:location-proof:v1:${ORIGIN}`);
  const info = Uint8Array.of(...label, ...clientRaw, ...serverRaw);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`WPL1|${aadOrigin}|/api/location/proof|`);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: Uint8Array.of(...aad, ...salt) }, key, frame);
  return Uint8Array.of(1, ...salt, ...clientRaw, ...iv, ...new Uint8Array(ciphertext));
}

describe("WPL1 location proof routes", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "location-envelope-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } satisfies Env;
  let adminId: string;
  let adminCookie: string;
  let otherCookie: string;

  function post(path: string, body?: unknown, options: RequestOptions = {}) {
    const headers = new Headers(options.headers);
    const origin = options.origin === undefined ? ORIGIN : options.origin;
    if (origin !== null) headers.set("Origin", origin);
    headers.set("cf-connecting-ip", options.ip ?? IP);
    if (options.cookie) headers.set("Cookie", options.cookie);
    const binary = body instanceof Uint8Array;
    if (body !== undefined && !headers.has("Content-Type")) headers.set("Content-Type", binary ? "application/octet-stream" : "application/json");
    const request = new Request(`${ORIGIN}${path}`, {
      method: "POST", headers, body: binary ? body : JSON.stringify(body),
    });
    Object.defineProperty(request, "cf", { value: { latitude: INSIDE.latitude, longitude: INSIDE.longitude, country: "KR", city: "Seoul" } });
    const execution = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    return worker.fetch(request, options.env ? { ...env, ...options.env } : env, execution);
  }

  async function mint(options?: RequestOptions): Promise<Challenge> {
    const response = await post("/api/location/challenge", undefined, options);
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    return await response.json() as Challenge;
  }

  async function checkRejected(response: Response) {
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(REJECTED);
    expect(response.headers.get("Set-Cookie")).toBeNull();
  }

  async function checkAccepted(response: Response) {
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    expect(response.headers.get("Set-Cookie")).toContain("wp_location=");
  }

  async function login(username: string) {
    const response = await post("/api/auth/sign-in/username", { username, password: PASSWORD });
    expect(response.status).toBe(200);
    return response.headers.getSetCookie().map((cookie) => cookie.split(";")[0]).join("; ");
  }

  beforeAll(async () => {
    const migration = await post("/_internal/migrate", undefined, { headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } });
    expect(migration.status).toBe(200);
    const bootstrap = await post("/api/admin/bootstrap", { email: "admin@envelope.test", name: "Admin", username: "envelopeadmin", password: PASSWORD }, {
      headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
    });
    expect(bootstrap.status).toBe(201);
    adminId = ((await bootstrap.json()) as { user: { id: string } }).user.id;
    adminCookie = await login("envelopeadmin");
    await createAuth(env).api.createUser({ body: {
      email: "other@envelope.test", name: "Other", password: PASSWORD, role: "user", data: { username: "envelopeother", emailVerified: true },
    } });
    otherCookie = await login("envelopeother");
    expect((await post("/api/admin/location/places", { name: "HQ", latitude: INSIDE.latitude, longitude: INSIDE.longitude, radiusM: 500 }, { cookie: adminCookie })).status).toBe(201);
  });

  test("accepts the encrypted proof and passes its fingerprint event ID to the risk policy", async () => {
    const options = { env: { FINGERPRINT_SERVER_API_KEY: "test-fingerprint-key" } };
    const lookup = spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = new URL(String(input));
      expect(url.origin).toBe("https://api.fpjs.io");
      const eventId = url.pathname.split("/").at(-1);
      return Response.json({
        event_id: eventId, timestamp: Date.now(), url: `${ORIGIN}/location`,
        identification: { visitor_id: "visitor", confidence: { score: 0.99 } },
        vpn: { vpn: eventId === "event-vpn" }, tampering: eventId === "event-tampered",
      });
    });
    try {
      const challenge = await mint(options);
      expect(challenge.challengeId).toMatch(/^[A-Za-z0-9_-]{22}$/);
      expect(challenge.publicKey).toMatch(/^[A-Za-z0-9_-]{87}$/);
      expect(decoded(challenge.publicKey)[0]).toBe(4);
      expect(Date.parse(challenge.expiresAt)).toBeGreaterThan(Date.now());
      const row = await db.prepare("SELECT private_jwk_sealed FROM location_proof_challenges WHERE id = ?").bind(challenge.challengeId).first<{ private_jwk_sealed: string }>();
      expect(row?.private_jwk_sealed).toStartWith("v1.");
      await checkAccepted(await post("/api/location/proof", await seal(challenge, {
        fingerprintEventId: "event-clean", altitude: 44, altitudeAccuracy: 9, heading: 360, speed: 0,
      }), { ...options, headers: { "Content-Type": "Application/Octet-Stream; version=1" } }));
      for (const fingerprintEventId of ["event-vpn", "event-tampered"]) {
        await checkRejected(await post("/api/location/proof", await seal(await mint(options), { fingerprintEventId }), options));
      }
      expect(lookup.mock.calls.map(([url]) => String(url))).toEqual([
        "https://api.fpjs.io/v4/events/event-clean", "https://api.fpjs.io/v4/events/event-vpn", "https://api.fpjs.io/v4/events/event-tampered",
      ]);
    } finally {
      lookup.mockRestore();
    }
  });

  test("plaintext JSON requires the exact legacy opt-in", async () => {
    await checkRejected(await post("/api/location/proof", INSIDE));
    await checkRejected(await post("/api/location/proof", INSIDE, { env: { LOCATION_PROOF_ALLOW_LEGACY_JSON: "TRUE" } }));
    const legacy = { env: { LOCATION_PROOF_ALLOW_LEGACY_JSON: "true" } };
    await checkAccepted(await post("/api/location/proof", INSIDE, legacy));
    await checkRejected(await post("/api/location/proof", new Uint8Array(3), legacy));
  });

  test("a replay of the same packet fails after the first request succeeds", async () => {
    const packet = await seal(await mint(), { padBytes: 16 });
    expect(packet.byteLength).toBe(190);
    await checkAccepted(await post("/api/location/proof", packet));
    await checkRejected(await post("/api/location/proof", packet));
  });

  test("only one of two concurrent submissions consumes the challenge", async () => {
    const packet = await seal(await mint());
    const responses = await Promise.all([post("/api/location/proof", packet), post("/api/location/proof", packet)]);
    responses.sort((left, right) => Number(right.headers.has("Set-Cookie")) - Number(left.headers.has("Set-Cookie")));
    await checkAccepted(responses[0]!);
    await checkRejected(responses[1]!);
  });

  test("a request from another IP is rejected and consumes the challenge", async () => {
    const packet = await seal(await mint({ ip: "198.51.100.10" }));
    await checkRejected(await post("/api/location/proof", packet, { ip: "198.51.100.11" }));
    await checkRejected(await post("/api/location/proof", packet));
  });

  test("a session-bound challenge requires the same user on submission", async () => {
    const options = { cookie: adminCookie, ip: "198.51.100.12" };
    for (const cookie of [undefined, otherCookie]) {
      const challenge = await mint(options);
      const row = await db.prepare("SELECT user_id FROM location_proof_challenges WHERE id = ?").bind(challenge.challengeId).first<{ user_id: string }>();
      expect(row?.user_id).toBe(adminId);
      await checkRejected(await post("/api/location/proof", await seal(challenge), { ...options, cookie }));
    }
    await checkAccepted(await post("/api/location/proof", await seal(await mint(options)), options));
  });

  test("rejects changed ciphertext and consumes the challenge", async () => {
    const original = await seal(await mint());
    const packet = original.slice();
    packet[94] = packet[94]! ^ 1;
    await checkRejected(await post("/api/location/proof", packet));
    await checkRejected(await post("/api/location/proof", original));
  });

  test("rejects invalid outer packet lengths, versions and point prefixes", async () => {
    const options = { ip: "198.51.100.18" };
    const packet = await seal(await mint(options), { padBytes: 16 });
    const oversized = new Uint8Array(1025);
    oversized.set(packet);
    const wrongVersion = packet.slice();
    wrongVersion[0] = 2;
    const wrongPointPrefix = packet.slice();
    wrongPointPrefix[17] = 2;
    for (const invalid of [packet.subarray(0, 189), oversized, wrongVersion, wrongPointPrefix]) {
      await checkRejected(await post("/api/location/proof", invalid, options));
    }
    await checkAccepted(await post("/api/location/proof", packet, options));
  });

  test("rejects the wrong origin in HKDF or in AAD", async () => {
    const options = { ip: "198.51.100.13" };
    const origin = "https://wrong.example";
    await checkRejected(await post("/api/location/proof", await seal(await mint(options), { origin }), options));
    await checkRejected(await post("/api/location/proof", await sealTestFrame(await mint(options), { aadOrigin: origin }), options));
  });

  test("rejects packets derived from the wrong server public key", async () => {
    const wrongServer = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const serverPublicKey = encoded(new Uint8Array(await crypto.subtle.exportKey("raw", wrongServer.publicKey)));
    await checkRejected(await post("/api/location/proof", await seal(await mint(), { serverPublicKey })));
  });

  test("rejects an expired challenge with an otherwise fresh packet", async () => {
    const challenge = await mint();
    const packet = await seal(challenge);
    await db.prepare("UPDATE location_proof_challenges SET expires_at = ? WHERE id = ?").bind(new Date().toISOString(), challenge.challengeId).run();
    await checkRejected(await post("/api/location/proof", packet));
  });

  const invalidProofs: Array<[string, () => ProofOverrides]> = [
    ["clock skew", () => ({ sentAtMs: Date.now() - 5 * 60_000, fixTimestampMs: Date.now() })],
    ["stale fix", () => ({ fixTimestampMs: Date.now() - 10 * 60_000 })],
    ["future fix", () => ({ fixTimestampMs: Date.now() + 120_000 })],
    ["non-finite send timestamp", () => ({ sentAtMs: NaN, fixTimestampMs: Date.now() })],
    ["webdriver flag", () => ({ webdriver: true })],
    ["synthetic flag", () => ({ synthetic: true })],
    ["supersonic speed", () => ({ speed: 999 })],
    ["invalid heading", () => ({ heading: 361 })],
    ["negative altitude accuracy", () => ({ altitudeAccuracy: -1 })],
  ];
  test.each(invalidProofs)("rejects %s", async (_name, overrides) => {
    const options = { ip: "198.51.100.14" };
    await checkRejected(await post("/api/location/proof", await seal(await mint(options), overrides()), options));
  });

  test("accepts the independently encoded frame", async () => {
    const options = { ip: "198.51.100.15" };
    await checkAccepted(await post("/api/location/proof", await sealTestFrame(await mint(options)), options));
  });

  test("rejects an authenticated frame with malformed UTF-8", async () => {
    const options = { ip: "198.51.100.16" };
    const packet = await sealTestFrame(await mint(options), { frameBytes: 81, edit: (frame) => {
      frame.setUint16(61, 1);
      frame.setUint8(63, 0xff);
      frame.setUint8(64, 16);
    } });
    await checkRejected(await post("/api/location/proof", packet, options));
  });

  const invalidFrames: Array<[string, (frame: DataView) => void]> = [
    ["wrong magic", (frame) => frame.setUint8(0, 0)],
    ["unknown flag", (frame) => frame.setUint8(4, 0x10)],
    ["excessive fingerprint length", (frame) => frame.setUint16(61, 257)],
    ["short padding", (frame) => frame.setUint8(63, 15)],
    ["truncated padding", (frame) => frame.setUint8(63, 17)],
  ];
  test.each(invalidFrames)("rejects an authenticated frame with %s", async (_name, edit) => {
    const options = { ip: "198.51.100.16" };
    await checkRejected(await post("/api/location/proof", await sealTestFrame(await mint(options), { edit }), options));
  });

  test("requires the exact origin and limits challenge issuance separately from proof attempts", async () => {
    const options = { ip: "198.51.100.17" };
    for (const origin of [null, `${ORIGIN}/`, "https://wrong.example"]) {
      const denied = await post("/api/location/challenge", undefined, { ...options, origin });
      expect(denied.status).toBe(403);
      expect(denied.headers.get("Cache-Control")).toBe("no-store");
      expect(await denied.json()).toEqual({ ok: false, reason: "unavailable" });
    }
    const challenge = await mint(options);
    for (let i = 1; i < 60; i += 1) await mint(options);
    const limited = await post("/api/location/challenge", undefined, options);
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Cache-Control")).toBe("no-store");
    expect(await limited.json()).toEqual({ ok: false, reason: "rate_limited" });
    await checkAccepted(await post("/api/location/proof", await seal(challenge), options));
  });
});

test("creates the challenge schema lazily, seals with AUTH_SECRET, and removes expired rows", async () => {
  const { db } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "location-envelope-secret-0123456789abcdef" } satisfies Env;
  const request = new Request(`${ORIGIN}/api/location/proof`, { headers: { "cf-connecting-ip": IP } });
  const now = Date.now();
  const challenge = await issueLocationProofChallenge(env, { request, userId: null, now });
  expect(Date.parse(challenge.expiresAt)).toBe(now + LOCATION_CHALLENGE_TTL_MS);
  const row = await db.prepare("SELECT private_jwk_sealed FROM location_proof_challenges WHERE id = ?").bind(challenge.challengeId).first<{ private_jwk_sealed: string }>();
  expect(row?.private_jwk_sealed).toMatch(/^hkdf1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  const fingerprintEventId = "한".repeat(85) + "a";
  const packet = await seal(challenge, { sentAtMs: now, fingerprintEventId, padBytes: 64 });
  expect(await openLocationProofEnvelope(env, { packet, request, userId: null, now })).toEqual({
    latitude: INSIDE.latitude, longitude: INSIDE.longitude, accuracyM: INSIDE.accuracy, fingerprintEventId,
  });

  const previous = await issueLocationProofChallenge(env, { request, userId: null, now });
  const current = await issueLocationProofChallenge(env, { request, userId: null, now: now + LOCATION_CHALLENGE_TTL_MS });
  const remaining = () => db.prepare("SELECT id FROM location_proof_challenges").all<{ id: string }>().then(({ results }) => results.map(({ id }) => id));
  expect(await remaining()).toEqual([current.challengeId]);
  expect(await openLocationProofEnvelope(env, { packet: await seal(previous), request, userId: null, now })).toBeNull();
  await cleanupFingerprintData(env, new Date(Date.parse(current.expiresAt)));
  expect(await remaining()).toEqual([current.challengeId]);
  await cleanupFingerprintData(env, new Date(Date.parse(current.expiresAt) + 1));
  expect(await remaining()).toEqual([]);
});
