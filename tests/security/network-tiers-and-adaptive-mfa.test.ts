import { afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { workpassClientId } from "../../src/auth/workpass";
import { digestVisitorId } from "../../src/security/fingerprint";
import { hasAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { mayOfferTrust } from "../../web/src/lib/trust-browser";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { generatePKCEPair } from "../oidc/oidc-crypto";
import { harness, ORIGIN, PASSWORD, totpNow } from "./hardening-harness";

const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
const wire = (bytes: number[]) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unwire = (value: string) => Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const cookieOf = (response: Response) => response.headers.getSetCookie().map(c => c.split(";")[0]).join("; ");
const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const priorSeen = "2025-01-01T00:00:00.000Z";
const standard = "standard-oidc", sensitive = "sensitive-oidc";
const employee = "employee@tiers.test", admin = "tieradmin@harden.test", unenrolled = "unenrolled@tiers.test";
const office = "203.0.113.15", isp = "198.51.100.88";

interface Network {
  ip: string;
  asn?: number;
  country?: string;
  visitor?: string;
  confidence?: number;
  datacenter?: boolean;
  signals?: Record<string, unknown>;
}

describe("network tiers at interactive authentication and issuance", () => {
  const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
  const { db } = h;
  let env: Env = h.env;
  let employeeId: string, employeeSecret: string, adminSecret: string;
  const originalFetch = globalThis.fetch;
  const events = new Map<string, unknown>();

  function call(path: string, { body, cookie = "", network, headers }: { body?: unknown; cookie?: string; network?: Network; headers?: Record<string, string> } = {}) {
    const req = new Request(ORIGIN + path, { method: body === undefined ? "GET" : "POST",
      headers: { origin: ORIGIN, "Content-Type": "application/json", cookie,
        ...headers, ...(network && { "cf-connecting-ip": network.ip }) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    if (network) Object.defineProperty(req, "cf", { value: { country: network.country ?? "KR", asn: network.asn ?? 4766 } });
    return mod.fetch(req, env, execution);
  }

  /** A request of the browser, as the checks behind an app see it. */
  function at(network: Network) {
    const request = new Request(ORIGIN, { headers: { "cf-connecting-ip": network.ip } });
    Object.defineProperty(request, "cf", { value: { country: network.country ?? "KR", asn: network.asn ?? 4766 } });
    return request;
  }

  function event(network: Network) {
    const id = crypto.randomUUID();
    events.set(id, { event_id: id, timestamp: Date.now(), url: ORIGIN + "/login", ip_address: network.ip,
      identification: { visitor_id: network.visitor ?? "device-A", confidence: { score: network.confidence ?? 0.99 } },
      ip_info: { v4: { asn: String(network.asn ?? 4766), datacenter_result: network.datacenter ?? false,
        geolocation: { country_code: network.country ?? "KR" } } }, ...network.signals });
    return id;
  }

  /** `seen`: where the device check saw the browser, when that is not where the request comes from. */
  async function login(email: string, network: Network, seen = network) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const start = await call("/api/opaque/auth/start", { network, body: { username: email,
      ke1: wire(ke1.serialize()), fingerprint: { event_id: event(seen) } } });
    expect(start.status).toBe(200);
    const result = await start.json() as { ke2: string; serverIdentity: string; credentialIdentifier: string; transcriptId: string };
    const done = await client.authFinish(KE2.deserialize(config, unwire(result.ke2)), result.serverIdentity, result.credentialIdentifier);
    if (done instanceof Error) throw done;
    return call("/api/opaque/auth/finish", { network, body: { username: email, transcriptId: result.transcriptId, ke3: wire(done.ke3.serialize()) } });
  }

  async function register(prefix: string, cookie: string, token?: string) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const initial = await client.registerInit(PASSWORD);
    if (initial instanceof Error) throw initial;
    const start = await call(prefix + "/start", { cookie, body: { token, registrationRequest: wire(initial.serialize()) } });
    expect(start.status).toBe(200);
    const data = await start.json() as { registrationResponse: string; serverIdentity: string; credentialIdentifier: string };
    const result = await client.registerFinish(RegistrationResponse.deserialize(config, unwire(data.registrationResponse)), data.serverIdentity, data.credentialIdentifier);
    if (result instanceof Error) throw result;
    expect((await call(prefix + "/finish", { cookie, body: { token, record: wire(result.record.serialize()) } })).ok).toBeTrue();
  }

  async function activate(email: string) {
    const response = await h.admin.call("/api/admin/users", { method: "POST", body: { email, name: "Employee", sendEmail: false } });
    expect(response.status).toBe(201);
    const data = await response.json() as { user: { id: string }; activation: { activationUrl: string } };
    await register("/api/activation/register", "", new URL(data.activation.activationUrl).hash.slice(1));
    return data.user.id;
  }

  async function enrollTotp(cookie: string) {
    await grantEnrollGate(db);
    const enabled = await call("/api/auth/two-factor/enable", { cookie, body: { password: PASSWORD } });
    expect(enabled.status).toBe(200);
    const secret = new URL(((await enabled.json()) as { totpURI: string }).totpURI).searchParams.get("secret")!;
    expect((await call("/api/auth/two-factor/verify-totp", { cookie, body: { code: await totpNow(secret) } })).status).toBe(200);
    return secret;
  }

  async function authorize(clientId: string, cookie: string, network: Network, headers?: Record<string, string>) {
    const pkce = await generatePKCEPair();
    return call("/api/auth/oauth2/authorize?" + new URLSearchParams({ client_id: clientId,
      redirect_uri: "https://rp.test/callback", response_type: "code", scope: "openid", state: crypto.randomUUID(),
      code_challenge: pkce.challenge, code_challenge_method: "S256", fingerprint_event_id: event(network) }), { cookie, network, headers });
  }

  async function assertBaselineOnly(network: Network, reason: string) {
    const loginResponse = await login(employee, network);
    expect(loginResponse.status).toBe(200);
    const cookie = cookieOf(loginResponse);
    const body = await loginResponse.json() as { token: string; stepUpChallenge?: unknown };
    expect(body.stepUpChallenge).toBeUndefined();
    const row = await db.prepare("SELECT reason, created_at, expires_at FROM session_adaptive_mfa_exemptions WHERE session_token = ? AND user_id = ?")
      .bind(body.token, employeeId).first<{ reason: string; created_at: string; expires_at: string }>();
    expect(row?.reason).toBe(reason);
    expect(Date.parse(row!.expires_at) - Date.parse(row!.created_at)).toBe(30 * 24 * 3600_000);
    expect(await (await call("/api/security/step-up/challenge", { cookie, network })).json()).toEqual({ required: false, state: "none" });
    const issued = await authorize(standard, cookie, network);
    expect(issued.status).toBe(302);
    const callback = new URL(issued.headers.get("Location")!);
    expect(callback.origin + callback.pathname).toBe("https://rp.test/callback");
    expect(callback.searchParams.get("code")).toBeTruthy();
    expect((await authorize(sensitive, cookie, network)).status).toBe(403);
    expect((await call("/api/auth/two-factor/get-totp-uri", { cookie, network, body: {} })).status).toBe(403);
    expect((await call("/api/admin/location", { cookie, network })).status).toBe(403);
    return cookie;
  }

  async function trust(visitor: string) {
    await db.prepare(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .bind(visitor, employeeId, await digestVisitorId(env, visitor), visitor, priorSeen, priorSeen,
        new Date(Date.now() + 30 * 86400_000).toISOString()).run();
  }
  const device = (id: string) => db.prepare("SELECT revoked_at, last_seen_at FROM trusted_devices WHERE id = ? AND user_id = ?")
    .bind(id, employeeId).first<{ revoked_at: string | null; last_seen_at: string }>();

  beforeAll(async () => {
    await h.setup("tieradmin");
    const adminCookie = [...h.admin.jar].map(([k, v]) => `${k}=${v}`).join("; ");
    await register("/api/opaque/register", adminCookie);
    employeeId = await activate(employee);
    await activate(unenrolled);
    employeeSecret = await enrollTotp(cookieOf(await login(employee, { ip: isp })));
    adminSecret = await enrollTotp(adminCookie);
    const now = new Date().toISOString();
    await db.prepare(`INSERT INTO location_places (id, name, latitude, longitude, radius_m, allowed_cidrs, allowed_asns, created_by, created_at, updated_at)
      VALUES ('office','Office',37,127,100,'["203.0.113.0/24"]','[64512]','test',?,?)`).bind(now, now).run();
    for (const app of [standard, sensitive]) {
      await db.prepare(`INSERT INTO oauthClient (id, clientId, name, redirectUris, scopes, grantTypes, responseTypes, tokenEndpointAuthMethod,
        applicationType, skipConsent, requirePKCE, disabled, createdAt, updatedAt) VALUES (?, ?, ?, '["https://rp.test/callback"]',
        '["openid"]', '["authorization_code"]', '["code"]', 'none', 'web', 1, 1, 0, ?, ?)`).bind(app, app, app, now, now).run();
      await db.prepare("INSERT INTO applications (id,slug,name,protocol,binding,enabled,created_by,created_at,updated_at) VALUES (?,?,?,'oidc',?,1,'test',?,?)")
        .bind(app, app, app, app, now, now).run();
      await db.prepare("INSERT INTO app_access_policies (subject,require_mfa,updated_by,updated_at) VALUES (?,?,'test',?)")
        .bind(`oidc:${app}`, Number(app === sensitive), now).run();
    }
  });

  beforeEach(async () => {
    env = { ...h.env, FINGERPRINT_SERVER_API_KEY: "test", FINGERPRINT_BLOCK_SIGN_IN: "true" };
    for (const table of ['"session"', 'trusted_devices', 'auth_device_observations', 'user_notifications',
      'fingerprint_lookup_limits', 'reputation_scores', 'session_adaptive_mfa_exemptions']) await db.prepare(`DELETE FROM ${table}`).run();
    await db.prepare("DELETE FROM audit_events WHERE event_type = 'authentication.trusted_device.auto_revoke'").run();
    events.clear();
    globalThis.fetch = (async input => {
      const url = new URL(String(input));
      if (url.origin !== "https://api.fpjs.io" || !url.pathname.startsWith("/v4/events/")) throw new Error("Unexpected provider request");
      const fixture = events.get(url.pathname.slice("/v4/events/".length));
      return fixture ? Response.json(fixture) : new Response(null, { status: 404 });
    }) as typeof fetch;
  });
  afterEach(() => { globalThis.fetch = originalFetch; });

  test.each([{ ip: office, datacenter: true }, { ip: isp, asn: 64512 }])("corporate CIDR or ASN exempts only baseline MFA %#", async net => {
    await assertBaselineOnly(net, "corporate_network");
  });

  describe.each(["true", "false"])("one address in the office and the other not (blocking: %s)", blocking => {
    beforeEach(() => { env.FINGERPRINT_BLOCK_SIGN_IN = blocking; });
    test.each([
      ["the device check saw the office, the request comes from outside", { ip: isp }, { ip: office }],
      ["the request comes from the office, the device check saw another address", { ip: office }, { ip: isp }],
      ["the same by the provider's number", { ip: isp, asn: 4766 }, { ip: "198.51.100.90", asn: 64512 }],
      ["and the other way round", { ip: isp, asn: 64512 }, { ip: "198.51.100.90", asn: 4766 }],
    ] as Array<[string, Network, Network]>)("is not the office: %s", async (_, network, seen) => {
      const signed = await login(employee, network, seen);
      expect(signed.status).toBe(200);
      expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true } });
      expect(await db.prepare("SELECT 1 FROM session_adaptive_mfa_exemptions LIMIT 1").first()).toBeNull();
    });
    test("both in the office are, also at two of its addresses", async () => {
      expect(await (await login(employee, { ip: office }, { ip: "203.0.113.99" })).json()).not.toHaveProperty("stepUpChallenge");
    });
  });

  test("an office administrator must verify TOTP before admin access", async () => {
    const net = { ip: office };
    const signed = await login(admin, net);
    expect(signed.status).toBe(200);
    expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true } });
    const cookie = cookieOf(signed);
    expect((await call("/api/admin/location", { cookie, network: net })).status).toBe(403);
    const verified = await call("/api/auth/two-factor/verify-totp", { cookie, network: net, body: { code: await totpNow(adminSecret) } });
    expect(verified.status).toBe(200);
    expect((await call("/api/admin/location", { cookie: cookieOf(verified) || cookie, network: net })).status).toBe(200);
  });

  test("external ISP requires a factor until the device is trusted", async () => {
    const net = { ip: isp };
    expect(await (await login(employee, net)).json()).toMatchObject({ stepUpChallenge: { required: true } });
    await trust("device-A");
    await assertBaselineOnly(net, "trusted_device");
    expect((await device("device-A"))!.last_seen_at > priorSeen).toBeTrue();
  });

  describe("why the second factor is asked for, where the device check only watches", () => {
    beforeEach(() => { env.FINGERPRINT_BLOCK_SIGN_IN = "false"; });
    const asked = async (network: Network) => {
      const signed = await login(employee, network);
      expect(signed.status).toBe(200);
      const { stepUpChallenge } = await signed.json() as { stepUpChallenge: { reasons: string[]; ui: { description: string } } };
      // The same again for the page that is opened later.
      expect(await (await call("/api/security/step-up/challenge", { cookie: cookieOf(signed), network })).json()).toMatchObject({ reasons: stepUpChallenge.reasons, ui: { description: stepUpChallenge.ui.description } });
      return stepUpChallenge;
    };
    const offered = (reasons: string[]) => mayOfferTrust({ reasons, fingerprint: { endpoint: "https://fp.test" } as never, passwordHeld: true, administrator: false });

    test.each([
      ["nothing", {}, []],
      ["a private window and developer tools", { incognito: true, developer_tools: true }, []],
      ["a VPN", { vpn: true }, ["vpn_detected"]],
      ["a proxy", { proxy: true }, ["proxy_detected"]],
    ] as Array<[string, Record<string, unknown>, string[]]>)("with %s", async (_, signals, found) => {
      const plain = await asked({ ip: isp, visitor: "first" });
      const { reasons, ui } = await asked({ ip: isp, visitor: "first", signals });
      expect(reasons).toEqual([plain.reasons[0]!, ...found]);
      expect(ui.description).toBe(plain.ui.description);
      expect(ui.description).not.toContain("새로운 기기");
      expect(offered(reasons)).toBe(found.length === 0);
    });
    test("a factor of one's own is called that, a requirement is called that", async () => {
      const own = await asked({ ip: isp });
      expect([own.reasons, own.ui.description]).toEqual([["mfa_enrolled"], "이 계정에는 2차 인증이 켜져 있어요. 인증을 마치면 계속할 수 있어요."]);
      const required = async (network: Network = { ip: isp }) => {
        const { reasons, ui } = await asked(network);
        expect(reasons[0]).toBe("mfa_required");
        expect(ui.description).toStartWith("관리자가 이 계정에 2차 인증을 필수로 정했어요.");
      };
      env.MFA_REQUIRE = "everyone";
      await required();
      await required({ ip: isp, signals: { vpn: true } });
      env.MFA_REQUIRE = "admins";
      expect((await asked({ ip: isp })).reasons).toEqual(["mfa_enrolled"]);
      env.MFA_REQUIRE = "off";
      const subject = `oidc:${await workpassClientId(env)}`;
      await db.prepare("INSERT INTO app_access_policies (subject, require_mfa, updated_by, updated_at) VALUES (?, 1, 'test', 'x')").bind(subject).run();
      try { await required(); } finally { await db.prepare("DELETE FROM app_access_policies WHERE subject = ?").bind(subject).run(); }
      await db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("helpdesk", employeeId).run();
      try { await required(); } finally { await db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("user", employeeId).run(); }
    });
    test("with more findings than are kept, the one that words the screen stays", async () => {
      const { reasons, ui } = await asked({ ip: isp, signals: { vpn: true, proxy: true, tampering: true, virtual_machine: true, high_activity_device: true, privacy_settings: true, rare_device: true } });
      expect(reasons).toHaveLength(5);
      expect(ui.description).not.toContain("새로운 기기");
      expect(offered(reasons)).toBeFalse();
    });
    test("without an event nothing is known of the device, and nothing is offered", async () => {
      const { reasons } = await asked({ ip: isp, signals: { event_id: "another" } });
      expect(reasons.slice(1)).toEqual(["invalid_event"]);
      expect(offered(reasons)).toBeFalse();
    });
  });

  describe("an exemption is looked at again whenever it is used", () => {
    beforeEach(() => { env.FINGERPRINT_BLOCK_SIGN_IN = "false"; });
    const exempt = async (token: string) => await db.prepare("SELECT reason, source_id FROM session_adaptive_mfa_exemptions WHERE session_token = ?").bind(token).first();
    async function signIn(network: Network) {
      const signed = await login(employee, network);
      const { token, stepUpChallenge } = await signed.json() as { token: string; stepUpChallenge?: unknown };
      expect(stepUpChallenge).toBeUndefined();
      return { token, cookie: cookieOf(signed) };
    }
    /** The app does not open, the person is still signed in, is asked, and with the code the app opens. */
    async function isAsked(cookie: string, token: string, network: Network) {
      const page = { accept: "text/html,*/*;q=0.8" };
      const stopped = await authorize(standard, cookie, network, page);
      const where = new URL(stopped.headers.get("location")!, ORIGIN);
      expect([stopped.status, where.pathname, where.searchParams.get("challenge")]).toEqual([302, "/verify-device", "1"]);
      expect(where.searchParams.get("next")).toStartWith("/api/auth/oauth2/authorize?client_id=standard-oidc");
      expect((await authorize(standard, cookie, network)).status).toBe(403);
      expect(await exempt(token)).toBeNull();
      expect(await (await call("/api/auth/get-session", { cookie, network })).json()).toMatchObject({ user: { id: employeeId } });
      expect(await (await call("/api/security/step-up/challenge", { cookie, network })).json()).toMatchObject({ required: true, reasons: ["mfa_enrolled"] });
      const verified = await call("/api/auth/two-factor/verify-totp", { cookie, network, body: { code: await totpNow(employeeSecret) } });
      expect(verified.status).toBe(200);
      const opened = await authorize(standard, cookieOf(verified) || cookie, network, page);
      expect(new URL(opened.headers.get("location")!).searchParams.get("code")).toBeTruthy();
    }
    const opens = async (cookie: string, network: Network) =>
      expect(new URL((await authorize(standard, cookie, network)).headers.get("location")!).searchParams.get("code")).toBeTruthy();

    test("away from the company network it is over, also after coming back", async () => {
      const { token, cookie } = await signIn({ ip: office });
      expect(await exempt(token)).toEqual({ reason: "corporate_network", source_id: "office" });
      await opens(cookie, { ip: "203.0.113.200" });
      expect((await authorize(standard, cookie, { ip: isp })).status).toBe(403);
      await isAsked(cookie, token, { ip: office });
    });
    test.each(["UPDATE location_places SET enabled = 0", "DELETE FROM location_places"])("without the place it is over: %s", async (change) => {
      const { token, cookie } = await signIn({ ip: office });
      await opens(cookie, { ip: office });
      const place = await db.prepare("SELECT * FROM location_places").first<Record<string, unknown>>();
      try {
        await db.prepare(change).run();
        await isAsked(cookie, token, { ip: office });
      } finally {
        await db.prepare("DELETE FROM location_places").run();
        const names = Object.keys(place!);
        await db.prepare(`INSERT INTO location_places (${names.join(", ")}) VALUES (${names.map(() => "?").join(", ")})`).bind(...Object.values(place!) as string[]).run();
      }
    });
    test.each([
      ["revoked", "UPDATE trusted_devices SET revoked_at = '2026-01-01T00:00:00.000Z'"],
      ["expired", "UPDATE trusted_devices SET expires_at = '2026-01-01T00:00:00.000Z'"],
      ["deleted", "DELETE FROM trusted_devices"],
    ])("with the trusted device %s it is over", async (_, change) => {
      await trust("device-A");
      const { token, cookie } = await signIn({ ip: isp });
      expect(await exempt(token)).toEqual({ reason: "trusted_device", source_id: "device-A" });
      await opens(cookie, { ip: "198.51.100.99" });
      await db.prepare(change).run();
      await isAsked(cookie, token, { ip: isp });
    });
    test("so it is once an administrator turns the exemption off", async () => {
      const { token, cookie } = await signIn({ ip: office });
      env.MFA_EXEMPT_CORPORATE_NETWORK = "off";
      await isAsked(cookie, token, { ip: office });
    });
    test("where no browser is behind the use, the place itself has to be there", async () => {
      const { token } = await signIn({ ip: office });
      expect(await hasAdaptiveMfaExemption(env, token, employeeId, null)).toBeTrue();
      await db.prepare("UPDATE location_places SET enabled = 0").run();
      try { expect(await hasAdaptiveMfaExemption(env, token, employeeId, null)).toBeFalse(); }
      finally { await db.prepare("UPDATE location_places SET enabled = 1").run(); }
    });
    test("a place that cannot be read refuses, but ends nothing", async () => {
      const { token } = await signIn({ ip: office });
      const broken = { ...env, DB: { prepare: (sql: string) => { if (sql.includes("location_places")) throw new Error("D1"); return db.prepare(sql); } } } as unknown as Env;
      expect(await hasAdaptiveMfaExemption(broken, token, employeeId, at({ ip: office }))).toBeFalse();
      expect(await hasAdaptiveMfaExemption(env, token, employeeId, at({ ip: office }))).toBeTrue();
    });
    test("nothing is written down for someone who owes no factor", async () => {
      const signed = await login(unenrolled, { ip: office });
      expect(signed.status).toBe(200);
      expect(await db.prepare("SELECT 1 FROM session_adaptive_mfa_exemptions").first()).toBeNull();
    });
  });

  test("promotion to a delegated role invalidates an already-issued baseline exemption", async () => {
    const signed = await login(employee, { ip: office });
    const { token } = await signed.json() as { token: string };
    expect(await hasAdaptiveMfaExemption(env, token, employeeId, at({ ip: office }))).toBeTrue();
    const original = await db.prepare('SELECT role FROM "user" WHERE id = ?').bind(employeeId).first<{ role: string | null }>();
    try {
      for (const role of ["auditor", "user,helpdesk", "app_admin"]) {
        await db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind(role, employeeId).run();
        expect(await hasAdaptiveMfaExemption(env, token, employeeId, at({ ip: office }))).toBeFalse();
      }
    } finally {
      await db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind(original!.role, employeeId).run();
    }
  });

  test("observed VPN risk still requires enrolled MFA on an office network and trusted device", async () => {
    env.FINGERPRINT_BLOCK_SIGN_IN = "false";
    await trust("device-A");
    const signed = await login(employee, { ip: office, signals: { vpn: true } });
    expect(signed.status).toBe(200);
    expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true } });
    expect(await db.prepare("SELECT 1 FROM session_adaptive_mfa_exemptions LIMIT 1").first()).toBeNull();
  });

  const degraded: Array<[string, Partial<Network>]> = [
    ["vpn_detected", { signals: { vpn: true } }], ["proxy_detected", { signals: { proxy: true } }],
    ["low_identification_confidence", { confidence: 0.3 }], ["rapid_network_change", {}],
  ];
  test.each(degraded)("%s removes trust for this sign-in without changing the device row", async (reason, options) => {
    await trust("device-A");
    if (reason === "rapid_network_change") await seedObservation("KR");
    const signed = await login(employee, { ip: isp, ...options });
    expect(signed.status).toBe(200);
    expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true, reasons: expect.arrayContaining([reason]) } });
    expect(await device("device-A")).toEqual({ revoked_at: null, last_seen_at: priorSeen });
  });

  async function seedObservation(country: string) {
    const digest = await digestVisitorId(env, "device-A");
    await db.prepare(`INSERT INTO auth_device_observations (id,user_id,visitor_digest,network_digest,country_code,occurred_at)
      VALUES (?, ?, ?, 'prior-network', ?, ?)`).bind(crypto.randomUUID(), employeeId, digest, country, new Date(Date.now() - 60000).toISOString()).run();
  }

  async function assertDenied(response: Response) {
    expect(response.status).toBe(403);
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(await response.json()).not.toHaveProperty("stepUpChallenge");
    expect(await db.prepare('SELECT 1 FROM "session" LIMIT 1').first()).toBeNull();
  }
  test.each([degraded[0]!, degraded[2]!])("%s denies an unenrolled account", async (_, options) => {
    await assertDenied(await login(unenrolled, { ip: isp, ...options }));
  });

  const hostile: Array<[string, Partial<Network>]> = [
    ["tor_network_detected", { signals: { ip_blocklist: { tor_node: true } } }],
    ["ip_blocklisted", { signals: { ip_blocklist: { attack_source: true } } }],
    ["datacenter_ip_detected", { datacenter: true }], ["bot_detected", { signals: { bot: "bad" } }],
    ["tampering_detected", { signals: { tampering: true } }], ["impossible_travel", {}],
  ];
  test.each(hostile)("%s denies issuance, alerts the owner and revokes only the matching device", async (reason, options) => {
    await trust("device-A");
    await trust("device-B");
    if (reason === "impossible_travel") await seedObservation("US");
    await assertDenied(await login(employee, { ip: isp, ...options }));
    expect((await device("device-A"))!.revoked_at).toBeTruthy();
    expect((await device("device-B"))!.revoked_at).toBeNull();
    expect(await db.prepare("SELECT 1 FROM audit_events WHERE actor_user_id = ? AND event_type = 'authentication.trusted_device.auto_revoke'").bind(employeeId).first()).not.toBeNull();
    expect(await db.prepare("SELECT 1 FROM user_notifications WHERE user_id = ? AND kind = 'risky_login_blocked'").bind(employeeId).first()).not.toBeNull();
    const decision = await db.prepare("SELECT reasons FROM fingerprint_risk_decisions WHERE user_id = ? AND action = 'deny' ORDER BY occurred_at DESC LIMIT 1")
      .bind(employeeId).first<{ reasons: string }>();
    expect(JSON.parse(decision!.reasons)).toContain(reason);
  });
  test("a hostile event from another visitor leaves the owner's device active", async () => {
    await trust("device-B");
    await assertDenied(await login(employee, { ip: isp, visitor: "other", signals: { ip_blocklist: { tor_node: true, attack_source: true } } }));
    expect(await device("device-B")).toEqual({ revoked_at: null, last_seen_at: priorSeen });
  });

  test("enforced country and ASN drift revokes the session and its linked trusted device", async () => {
    env = { ...env, SESSION_BINDING_MODE: "enforce", SESSION_BINDING_GEOIP: "country", SESSION_BINDING_NETWORK: "asn" };
    await trust("device-A");
    await trust("device-B");
    const signed = await login(employee, { ip: isp, country: "KR", asn: 4766 });
    expect(signed.status).toBe(200);
    const response = await call("/api/auth/get-session", { cookie: cookieOf(signed), network: { ip: isp, country: "US", asn: 15169 } });
    expect(response.status).toBe(401);
    expect(await db.prepare('SELECT 1 FROM "session" LIMIT 1').first()).toBeNull();
    expect((await device("device-A"))!.revoked_at).toBeTruthy();
    expect((await device("device-B"))!.revoked_at).toBeNull();
  });

  test.each(["introspect", "identify", "challenge"])("IDX %s uniformly rejects dirty networks before identification", async path => {
    env.PRE_AUTH_BLOCKED_COUNTRIES = "KP";
    await db.prepare("INSERT INTO reputation_scores (kind, identifier, score, updated_at) VALUES ('ip', ?, -3, ?)").bind(isp, new Date().toISOString()).run();
    for (const network of [{ ip: office, country: "T1" }, { ip: office, country: "KP" }, { ip: isp, country: "KR" }]) {
      const denied = await call(`/idp/idx/${path}`, { network, body: {} });
      expect(denied.status).toBe(403);
      expect(await denied.json()).toMatchObject({ errorSummary: "접속하신 네트워크에서는 로그인을 진행할 수 없습니다." });
    }
  });

  test("bound static GeoIP and explicit IP reputation apply before decoding an OPAQUE message", async () => {
    const now = new Date().toISOString();
    const enter = (country: string, asn: number) => call("/api/opaque/auth/start", { body: {}, network: { ip: isp, country, asn } });
    await db.prepare(`INSERT INTO policies (id,name,type,config,enabled,execution_logging,created_by,created_at)
      VALUES ('network-test','network-test','geoip','{"countries":["KR"],"asns":[64512]}',1,0,'test',?)`).bind(now).run();
    await db.prepare(`INSERT INTO policy_bindings (id,target,target_ref,policy_id,created_by,created_at)
      VALUES ('network-test','login','','network-test','test',?)`).bind(now).run();
    try {
      expect((await enter("US", 4766)).status).toBe(403);
      expect((await enter("US", 64512)).status).toBe(400);
      await db.prepare("UPDATE policy_bindings SET negate = 1 WHERE id = 'network-test'").run();
      expect((await enter("KR", 4766)).status).toBe(403);
      await db.prepare("UPDATE policy_bindings SET negate = 0 WHERE id = 'network-test'").run();
      await db.prepare("UPDATE policies SET type = 'reputation', config = ? WHERE id = 'network-test'").bind(JSON.stringify({ check: "both", threshold: -2 })).run();
      await db.prepare("INSERT INTO reputation_scores (kind,identifier,score,updated_at) VALUES ('ip',?,-2,?)").bind(isp, now).run();
      env.PRE_AUTH_IP_REPUTATION_THRESHOLD = "-5";
      expect((await enter("KR", 4766)).status).toBe(403);
      await db.prepare("UPDATE policy_bindings SET enabled = 0 WHERE id = 'network-test'").run();
      expect((await enter("KR", 4766)).status).toBe(400);
      env.PRE_AUTH_IP_REPUTATION_THRESHOLD = "-2";
      expect((await enter("KR", 4766)).status).toBe(403);
    } finally {
      await db.prepare("DELETE FROM policies WHERE id = 'network-test'").run();
    }
  });
});
