import { describe, expect, test } from "bun:test";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import {
  digestVisitorId,
  evaluateFingerprintRisk,
  fingerprintSignalSnapshot,
  SIGNALS_NOT_ON_FREE_PLAN,
  verifyFingerprintEvent,
} from "../../src/security/fingerprint";
import { recordDeviceCheck } from "../../src/security/device-check-history";
import { TestD1 } from "../helpers/test-d1";

// An event the way the v4 Server API returns it on the Free plan: identification, IP geolocation, VPN, proxy,
// tampering, developer tools, velocity, suspect score, high activity and the IP blocklist; no bot, incognito,
// virtual machine, rare device, privacy-focused browser or raw attributes (fingerprint.com/pricing).
const FREE_EVENT = {
  event_id: "event",
  timestamp: 0,
  source: "device",
  url: "https://idp.test/login",
  ip_address: "203.0.113.10",
  identification: { visitor_id: "visitor", confidence: { score: 0.98, version: "v1.1" }, visitor_found: true, first_seen_at: 1758069706642, last_seen_at: 1758069706642 },
  ip_info: { v4: { address: "203.0.113.10", asn: "64500", asn_name: "Example Telecom", datacenter_result: false,
    geolocation: { country_code: "KR", country_name: "South Korea", city_name: "Seoul", timezone: "Asia/Seoul", accuracy_radius: 20, latitude: 37.57, longitude: 126.98, subdivisions: [{ iso_code: "11", name: "Seoul" }] } } },
  vpn: false, vpn_confidence: "high", vpn_origin_timezone: "Asia/Seoul", vpn_origin_country: "KR", vpn_methods: { timezone_mismatch: false, public_vpn: false, relay: false },
  proxy: false, proxy_confidence: "high",
  tampering: false, tampering_confidence: "high", tampering_details: { anomaly_score: 0.01 },
  developer_tools: false,
  suspect_score: 0,
  high_activity_device: false,
  ip_blocklist: { email_spam: false, attack_source: false, tor_node: false },
  velocity: { events: { "5_minutes": 1, "1_hour": 2, "24_hours": 3 }, distinct_ip: { "5_minutes": 1, "1_hour": 1 } },
  browser_details: { browser_name: "Chrome", browser_major_version: "140", browser_full_version: "140.0.0", os: "Mac OS X", os_version: "10.15.7", device: "Other" },
};

const env = {
  AUTH_SECRET: "free-plan-secret",
  AUTH_BASE_URL: "https://idp.test",
  FINGERPRINT_SERVER_API_KEY: "test",
  GEOIP_CHECK_IMPOSSIBLE_TRAVEL: "false",
} as unknown as Env;

async function setup() {
  const db = new TestD1();
  const testEnv = { ...env, DB: db as unknown as Env["DB"] };
  await ensureApplicationTables(testEnv);
  return { db, testEnv };
}

async function verify(testEnv: Env, extra: Record<string, unknown> = {}, without: string[] = []) {
  const original = globalThis.fetch;
  const body: Record<string, unknown> = { ...FREE_EVENT, timestamp: Date.now(), ...extra };
  for (const key of without) delete body[key];
  globalThis.fetch = (async () => Response.json(body)) as typeof fetch;
  try {
    return await verifyFingerprintEvent({ env: testEnv, eventId: "event", request: new Request("https://idp.test") });
  } finally {
    globalThis.fetch = original;
  }
}

describe("an event as the Free plan returns it", () => {
  test("parses, with every included signal and its details", async () => {
    const { testEnv } = await setup();
    const { event, error } = await verify(testEnv);
    expect(error).toBeUndefined();
    expect(event).toMatchObject({
      confidence: 0.98, visitorFound: true, vpn: false, vpnConfidence: "high", vpnOriginCountry: "KR", proxy: false,
      tampering: false, tamperingAnomalyScore: 0.01, developerTools: false, suspectScore: 0, highActivityDevice: false,
      torNode: false, attackSource: false, emailSpam: false, datacenterIp: false, countryCode: "KR",
      place: { countryName: "South Korea", city: "Seoul", region: "Seoul", timezone: "Asia/Seoul", accuracyKm: 20 },
      velocity: { events: { m5: 1, h1: 2, h24: 3 }, distinct_ip: { m5: 1, h1: 1, h24: null } },
      browser: { name: "Chrome", version: "140.0.0", os: "Mac OS X", osVersion: "10.15.7", device: "Other" },
    });
    // What the plan leaves out is not provided, never "no".
    for (const name of ["bot", "incognito", "virtualMachine", "rareDevice", "privacySettings", "simulator"] as const) {
      expect(event![name]).toBeUndefined();
    }
  });

  const shapes: Array<[string, unknown]> = [["absent", undefined], ["null", null], ["an unknown object", { result: true }], ["a string", "true"], ["a number", 1], ["an array", []]];
  test.each(shapes)("a left-out signal that is %s parses and reads as not provided", async (_, value) => {
    const { testEnv } = await setup();
    const extra = Object.fromEntries(SIGNALS_NOT_ON_FREE_PLAN.map((name) => [name, value]));
    const { event, error } = await verify(testEnv, value === undefined ? {} : extra);
    expect(error).toBeUndefined();
    expect([event!.bot, event!.incognito, event!.virtualMachine, event!.rareDevice, event!.privacySettings, event!.simulator]).toEqual(Array(6).fill(undefined));
    const snapshot = fingerprintSignalSnapshot(event!);
    expect([snapshot.bot, snapshot.incognito, snapshot.virtualMachine, snapshot.rareDevice, snapshot.privacySettings]).toEqual(Array(5).fill(null));
  });

  test("an included signal that is null is not provided, and neither blocks nor counts as clean", async () => {
    const { testEnv } = await setup();
    const nulls = { tampering: null, vpn: null, proxy: null, developer_tools: null, high_activity_device: null, suspect_score: null, ip_blocklist: null, ip_info: null, velocity: null };
    const { event, error } = await verify(testEnv, nulls);
    expect(error).toBeUndefined();
    expect(event).toMatchObject({ tampering: undefined, vpn: undefined, proxy: undefined, developerTools: undefined, suspectScore: undefined, torNode: undefined, countryCode: null });
    expect(fingerprintSignalSnapshot(event!)).toMatchObject({ tampering: null, vpn: null, proxy: null, developerTools: null, suspectScore: null, torNode: null });
    // Nothing decided on a missing signal: only that the device is not one this account trusts.
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    expect(risk.reasons).toEqual(["untrusted_device"]);
  });

  test("an included signal of the wrong type still refuses the event, as before", async () => {
    const { testEnv } = await setup();
    for (const extra of [{ tampering: "false" }, { vpn: "false" }, { ip_blocklist: [] }, { suspect_score: "0" }, { ip_info: { v4: { asn: 1 } } }]) {
      expect((await verify(testEnv, extra)).error).toBe("invalid_event");
    }
  });

  test("without a confidence score the event parses, but the device is not taken as trusted", async () => {
    const { db, testEnv } = await setup();
    const digest = await digestVisitorId(testEnv, "visitor");
    await db.prepare(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at)
      VALUES ('trusted', 'user', ?, 'Mac', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z')`).bind(digest).run();
    const { event } = await verify(testEnv, { identification: { visitor_id: "visitor" } });
    expect(event!.confidence).toBeNull();
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    expect(risk).toMatchObject({ reasons: ["untrusted_device"], trustedDeviceId: null });
    // With the score the same device is the trusted one.
    const scored = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: { ...event!, confidence: 0.99 } });
    expect(scored).toMatchObject({ reasons: [], trustedDeviceId: "trusted", action: "allow" });
    // A malformed score still refuses the event.
    expect((await verify(testEnv, { identification: { visitor_id: "visitor", confidence: { score: 2 } } })).error).toBe("invalid_event");
  });

  test("our record keeps not provided as NULL, apart from no", async () => {
    const { db, testEnv } = await setup();
    const { event } = await verify(testEnv, { tampering: null, bot: "unknown-value" });
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    const id = await recordDeviceCheck(testEnv, { userId: "user", action: "login.password", request: new Request("https://idp.test"), risk, event });
    const row = await db.prepare("SELECT tampering, vpn, bot, incognito, confidence, suspect_score, velocity, city_name FROM device_check_signals WHERE id = ?").bind(id).first();
    expect(row).toEqual({ tampering: null, vpn: 0, bot: null, incognito: null, confidence: 0.98, suspect_score: 0, velocity: JSON.stringify({ events: { m5: 1, h1: 2, h24: 3 }, distinct_ip: { m5: 1, h1: 1, h24: null } }), city_name: "Seoul" });
  });
});
