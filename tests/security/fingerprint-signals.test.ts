import { describe, expect, test } from "bun:test";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import {
  digestVisitorId,
  evaluateFingerprintRisk,
  isNewDeviceOnly,
  recordFingerprintObservation,
  verifyFingerprintEvent,
} from "../../src/security/fingerprint";
import { bindSessionNetwork, enforceSessionNetworkBinding } from "../../src/security/session-geo-binding";
import { hashSessionToken } from "../../src/users/login-history";
import { TestD1 } from "../helpers/test-d1";

const env = {
  AUTH_SECRET: "fingerprint-test-secret",
  AUTH_BASE_URL: "https://idp.test",
  FINGERPRINT_SERVER_API_KEY: "test",
  GEOIP_CHECK_IMPOSSIBLE_TRAVEL: "false",
  DB: { prepare: () => ({ bind: () => ({
    first: async () => ({ id: "trusted", mfa_verified: 1 }),
    all: async () => ({ results: [] }),
    run: async () => ({ meta: { changes: 0 } }),
  }) }) },
} as unknown as Env;

const lastSeenAt = "2026-01-01T00:00:00.000Z";

async function setup() {
  const db = new TestD1();
  const testEnv = { ...env, DB: db as unknown as Env["DB"] };
  await ensureApplicationTables(testEnv);
  return { db, testEnv };
}

async function seedTrustedDevice(testEnv: Env, id: string, userId: string, visitorId: string) {
  const digest = await digestVisitorId(testEnv, visitorId);
  await testEnv.DB.prepare(
    `INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(id, userId, digest, id, lastSeenAt, lastSeenAt, "2099-01-01T00:00:00.000Z").run();
  return digest;
}

async function parse(extra: Record<string, unknown>) {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => Response.json({
    event_id: "event", timestamp: Date.now(), url: "https://idp.test/login",
    identification: { visitor_id: "visitor", confidence: { score: 0.99 } },
    ...extra,
  })) as typeof fetch;
  try {
    return await verifyFingerprintEvent({ env, eventId: "event", request: new Request("https://idp.test") });
  } finally {
    globalThis.fetch = original;
  }
}

describe("Fingerprint Smart Signals", () => {
  test("accepts all signals and both IP versions", async () => {
    const { event } = await parse({
      vpn: { vpn: true }, proxy: { proxy: true }, virtual_machine: { virtual_machine: true },
      incognito: true, developer_tools: true, privacy_settings: true, simulator: true,
      rare_device: true, high_activity_device: true,
      ip_blocklist: { tor_node: true, attack_source: true, email_spam: true, extra: 1 },
      ip_info: { v4: { asn: "1", datacenter_result: false, geolocation: { country_code: "US" } }, v6: { asn: "2", datacenter_result: true } },
    });
    expect(event).toMatchObject({ vpn: true, proxy: true, virtualMachine: true, incognito: true, developerTools: true, privacySettings: true, simulator: true, rareDevice: true, highActivityDevice: true, torNode: true, attackSource: true, emailSpam: true, asnV4: "1", asnV6: "2", datacenterIp: true, countryCode: "US" });
    const risk = await evaluateFingerprintRisk({ env, userId: "user", event: event! });
    expect(risk.action).toBe("deny");
    expect(risk.reasons).toHaveLength(12);
  });

  // Signals the Free plan includes. Those it leaves out read as not provided instead (fingerprint-free-plan.test.ts).
  const invalid: Array<Record<string, unknown>> = [
    { vpn: { vpn: "true" } }, { vpn: [] }, { proxy: { proxy: 1 } },
    ...["developer_tools", "high_activity_device", "tampering"].map((key) => ({ [key]: "true" })),
    ...["tor_node", "attack_source", "email_spam"].map((key) => ({ ip_blocklist: { [key]: 1 } })),
    { ip_blocklist: [] }, { ip_info: { v4: { asn: 5 } } },
    { ip_info: { v6: { datacenter_result: "true" } } },
  ];
  test.each(invalid)("rejects malformed signal %#", async (value) => {
    expect((await parse(value)).error).toBe("invalid_event");
  });

  const cases: Array<[Record<string, unknown>, string, string]> = [
    [{ vpn: true }, "vpn_detected", "step_up"],
    [{ proxy: true }, "proxy_detected", "step_up"],
    [{ incognito: true }, "incognito_detected", "allow"],
    [{ privacy_settings: true }, "privacy_settings_detected", "step_up"],
    [{ rare_device: true }, "rare_device_detected", "step_up"],
    [{ high_activity_device: true }, "high_activity_device_detected", "step_up"],
    [{ simulator: true }, "simulator_detected", "step_up"],
    [{ ip_info: { v6: { datacenter_result: true } } }, "datacenter_ip_detected", "deny"],
    [{ ip_blocklist: { tor_node: true } }, "tor_network_detected", "deny"],
    [{ ip_blocklist: { attack_source: true } }, "ip_blocklisted", "deny"],
    [{ ip_blocklist: { email_spam: true } }, "ip_blocklisted", "deny"],
    [{ ip_blocklist: { attack_source: true, email_spam: true } }, "ip_blocklisted", "deny"],
    [{ virtual_machine: true }, "virtual_machine_detected", "step_up"],
    [{ tampering: true }, "tampering_detected", "deny"],
    [{ developer_tools: true }, "developer_tools_detected", "allow"],
  ];
  test.each(cases)("classifies signal %#", async (raw, reason, action) => {
    const { event } = await parse(raw);
    expect(event).not.toBeNull();
    const risk = await evaluateFingerprintRisk({ env, userId: "user", event: event! });
    expect(risk.action).toBe(action);
    expect(risk.reasons).toEqual([reason]);
  });

  test("ignores retired signals and emits no reasons for absent signals", async () => {
    for (const raw of [{}, { mitm_attack: true, location_spoofing: { obsolete: true } }]) {
      const { event } = await parse(raw);
      expect(event).not.toBeNull();
      const risk = await evaluateFingerprintRisk({ env, userId: "user", event: event! });
      expect(risk.action).toBe("allow");
      expect(risk.reasons).toEqual([]);
    }
  });

  test("low confidence requires MFA even on an otherwise new device", async () => {
    const { testEnv } = await setup();
    const { event } = await parse({ identification: { visitor_id: "visitor", confidence: { score: 0.5 } } });
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    expect(risk).toMatchObject({
      action: "step_up", networkTier: "tier2_degraded", reasons: ["low_identification_confidence"],
    });
    expect(isNewDeviceOnly(risk.reasons)).toBe(false);

    const clean = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: { ...event!, confidence: 0.99 } });
    expect(clean).toMatchObject({ action: "step_up", networkTier: "tier1_clean", reasons: ["untrusted_device"] });
    expect(isNewDeviceOnly(clean.reasons)).toBe(true);
  });

  test("corporate CIDR and ASN exempt datacenter IPs and allow regular employees on new devices", async () => {
    const { db, testEnv } = await setup();
    await db.prepare(
      `INSERT INTO location_places
        (id, name, latitude, longitude, radius_m, allowed_cidrs, allowed_asns, created_by, created_at, updated_at)
       VALUES ('office', 'Office', 37, 127, 100, '["203.0.113.0/24"]', '[64512]', 'admin', ?, ?)`,
    ).bind(lastSeenAt, lastSeenAt).run();

    for (const raw of [
      { ip_address: "203.0.113.10", ip_info: { v4: { datacenter_result: true } } },
      { ip_address: "192.0.2.10", ip_info: { v6: { asn: "AS64512", datacenter_result: true } } },
    ]) {
      const { event } = await parse(raw);
      const input = { env: testEnv, userId: "user", event: event! };
      expect(await evaluateFingerprintRisk(input)).toMatchObject({
        action: "allow", networkTier: "tier0_corporate", reasons: ["untrusted_device"],
      });
      expect(await evaluateFingerprintRisk({ ...input, isPrivilegedUser: true })).toMatchObject({
        action: "step_up", networkTier: "tier0_corporate", reasons: ["untrusted_device"],
      });
      expect(await evaluateFingerprintRisk({ ...input, env: { ...testEnv, MFA_EXEMPT_CORPORATE_NETWORK: "off" } }))
        .toMatchObject({ action: "step_up", networkTier: "tier0_corporate" });
      expect(await evaluateFingerprintRisk({ ...input, event: { ...event!, vpn: true } }))
        .toMatchObject({ action: "step_up", networkTier: "tier2_degraded", reasons: ["vpn_detected", "untrusted_device"] });
    }

    const { event } = await parse({
      ip_info: { v4: { datacenter_result: true, geolocation: { country_code: "T1" } } },
    });
    const request = new Request("https://idp.test", { headers: { "cf-connecting-ip": "203.0.113.10" } });
    expect(event?.countryCode).toBe("T1");
    expect(await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event!, request }))
      .toMatchObject({ action: "deny", networkTier: "tier3_hostile", reasons: ["datacenter_ip_detected", "untrusted_device"] });
  });

  test("Tier 3 revokes only the exact trusted device and audits the revocation", async () => {
    const { db, testEnv } = await setup();
    await seedTrustedDevice(testEnv, "matching", "user", "visitor");
    await seedTrustedDevice(testEnv, "other-device", "user", "other-visitor");
    await seedTrustedDevice(testEnv, "other-user", "other-user", "visitor");
    const { event } = await parse({ tampering: true });

    const unmatched = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: { ...event!, visitorId: "unknown" } });
    expect(unmatched).toMatchObject({ action: "deny", networkTier: "tier3_hostile", trustedDeviceId: null, trustedDeviceRevoked: false });
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    expect(risk).toMatchObject({ action: "deny", networkTier: "tier3_hostile", trustedDeviceId: "matching", trustedDeviceRevoked: true });
    await recordFingerprintObservation({ env: testEnv, userId: "user", event: event!, risk });
    const revoked = await db.prepare("SELECT id, last_seen_at FROM trusted_devices WHERE revoked_at IS NOT NULL").all();
    expect(revoked.results).toEqual([{ id: "matching", last_seen_at: lastSeenAt }]);

    const audit = await db.prepare(
      "SELECT event_context FROM audit_events WHERE event_type = 'authentication.trusted_device.auto_revoke' AND actor_user_id = 'user'",
    ).first<{ event_context: string }>();
    expect(JSON.parse(audit!.event_context)).toEqual({ deviceId: "matching", reasons: ["tampering_detected"], origin: { kind: "system" } });
  });

  test("Tier 2 suspends trusted-device benefits and preserves last seen until an allowed observation", async () => {
    const { db, testEnv } = await setup();
    await seedTrustedDevice(testEnv, "trusted", "user", "visitor");
    const { event } = await parse({ vpn: true });
    const risk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: event! });
    expect(risk).toMatchObject({
      action: "step_up", networkTier: "tier2_degraded", reasons: ["vpn_detected"],
      trustedDeviceId: "trusted", trustedDeviceRevoked: false,
    });
    await recordFingerprintObservation({ env: testEnv, userId: "user", event: event!, risk });
    const device = db.prepare("SELECT revoked_at, last_seen_at FROM trusted_devices WHERE id = 'trusted'");
    expect(await device.first()).toEqual({ revoked_at: null, last_seen_at: lastSeenAt });

    const cleanEvent = { ...event!, vpn: false };
    const cleanRisk = await evaluateFingerprintRisk({ env: testEnv, userId: "user", event: cleanEvent });
    expect(cleanRisk).toMatchObject({ action: "allow", networkTier: "tier1_clean", trustedDeviceId: "trusted" });
    await recordFingerprintObservation({ env: testEnv, userId: "user", event: cleanEvent, risk: cleanRisk });
    expect((await device.first<{ last_seen_at: string }>())!.last_seen_at).not.toBe(lastSeenAt);
  });
});

describe("session binding trusted-device revocation", () => {
  test.each(["binding", "history", "legacy"])("revokes the linked device using %s", async (source) => {
    const { db, testEnv } = await setup();
    testEnv.SESSION_BINDING_MODE = "enforce";
    testEnv.SESSION_BINDING_NETWORK = "asn";
    const sessionToken = "bound-session";
    const userId = "user";
    const path = "/api/auth/get-session";
    const request = (asn: number) => Object.assign(new Request(`https://idp.test${path}`), { cf: { asn } });
    const visitorDigest = await seedTrustedDevice(testEnv, "linked", userId, "visitor");
    const otherDigest = await seedTrustedDevice(testEnv, "other-device", userId, "other-visitor");
    db.exec('CREATE TABLE "session" (token TEXT PRIMARY KEY, "userId" TEXT NOT NULL)');
    await db.prepare('INSERT INTO "session" (token, "userId") VALUES (?, ?)').bind(sessionToken, userId).run();
    await db.prepare(
      `INSERT INTO login_history (id, user_id, occurred_at, session_token_hash, visitor_digest) VALUES (?, ?, ?, ?, ?)`,
    ).bind("login", userId, lastSeenAt, await hashSessionToken(sessionToken), source === "binding" ? otherDigest : visitorDigest).run();
    if (source === "legacy") {
      db.exec("ALTER TABLE session_network_bindings DROP COLUMN visitor_digest");
      db.exec("DROP TABLE session_adaptive_mfa_exemptions");
    } else {
      await db.prepare(
        `INSERT INTO session_adaptive_mfa_exemptions (session_token, user_id, reason, created_at, expires_at)
         VALUES (?, ?, 'trusted_device', ?, ?)`,
      ).bind(sessionToken, userId, lastSeenAt, "2099-01-01T00:00:00.000Z").run();
    }
    const binding = { env: testEnv, sessionToken, userId, request: request(64512) };
    expect(await bindSessionNetwork(binding)).toBe(true);
    if (source !== "history") {
      expect(await bindSessionNetwork({ ...binding, request: request(64513), visitorDigest })).toBe(true);
    }

    const input = { env: testEnv, sessionToken, userId, request: request(64513), path };
    expect(await enforceSessionNetworkBinding({ ...input, env: { ...testEnv, SESSION_BINDING_MODE: "observe" } })).toBeNull();
    expect(await db.prepare("SELECT id FROM trusted_devices WHERE revoked_at IS NOT NULL").first()).toBeNull();
    expect((await enforceSessionNetworkBinding(input))?.status).toBe(401);
    expect(await db.prepare('SELECT token FROM "session" WHERE token = ?').bind(sessionToken).first()).toBeNull();
    expect((await db.prepare("SELECT id FROM trusted_devices WHERE revoked_at IS NOT NULL").all()).results).toEqual([{ id: "linked" }]);
    if (source !== "legacy") {
      expect(await db.prepare("SELECT session_token FROM session_adaptive_mfa_exemptions").first()).toBeNull();
    }
    const audit = await db.prepare(
      "SELECT event_context FROM audit_events WHERE event_type = 'authentication.trusted_device.session_binding_revoke' AND request_path = ?",
    ).bind(path).first<{ event_context: string }>();
    expect(JSON.parse(audit!.event_context)).toEqual({ deviceId: "linked", reason: "network_moved", origin: { kind: "system" } });
  });
});
