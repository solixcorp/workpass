import { afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { workpassClientId } from "../../src/auth/workpass";
import { digestVisitorId } from "../../src/security/fingerprint";
import { getStepUpChallenge } from "../../src/security/step-up";
import { SESSION_APP_PATH, SESSION_USE_PATH } from "../../src/security/session-trust-contract";
import { evaluateAdaptiveMfaExemption, hasAdaptiveMfaExemption, recordAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { generatePKCEPair } from "../oidc/oidc-crypto";
import { forgetUsedCodes, harness, ORIGIN, PASSWORD, totpNow as codeNow } from "./hardening-harness";

const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
const wire = (bytes: number[]) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unwire = (value: string) => Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const cookieOf = (response: Response) => response.headers.getSetCookie().map(c => c.split(";")[0]).join("; ");
/** What runs on after a response: mail and text messages. */
let behind: Promise<unknown>[] = [];
const settled = async () => { while (behind.length) await Promise.all(behind.splice(0)); };
const execution = { waitUntil(work: Promise<unknown>) { behind.push(work); }, passThroughOnException() {} } as unknown as ExecutionContext;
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
  // Many sign-ins within one code's time.
  const totpNow = async (secret: string) => { await forgetUsedCodes(h.db); return codeNow(secret); };
  const { db } = h;
  let env: Env = h.env;
  let employeeId: string, unenrolledId: string, employeeSecret: string, adminSecret: string;
  const originalFetch = globalThis.fetch;
  const events = new Map<string, unknown>();

  function call(path: string, { body, cookie = "", network, headers }: { body?: unknown; cookie?: string; network?: Network; headers?: Record<string, string> } = {}, method = body === undefined ? "GET" : "POST") {
    const req = new Request(ORIGIN + path, { method,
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
  async function login(email: string, network: Network, seen = network, authenticatorCode?: string, eventId: string | null = event(seen)) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const start = await call("/api/opaque/auth/start", { network, body: { username: email,
      ke1: wire(ke1.serialize()), fingerprint: { event_id: eventId }, ...(authenticatorCode ? { authenticatorCode } : {}) } });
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

  async function authorize(clientId: string, cookie: string, network: Network) {
    const pkce = await generatePKCEPair();
    return call("/api/auth/oauth2/authorize?" + new URLSearchParams({ client_id: clientId,
      redirect_uri: "https://rp.test/callback", response_type: "code", scope: "openid", state: crypto.randomUUID(),
      code_challenge: pkce.challenge, code_challenge_method: "S256" }), { cookie, network, headers: { accept: "text/html" } });
  }

  async function verifyOpening(response: Response, cookie: string, network: Network) {
    const where = new URL(response.headers.get("location")!, ORIGIN);
    expect([response.status, where.pathname]).toEqual([303, "/verify-device"]);
    const id = where.searchParams.get("opening");
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    const path = `/api/security/app-openings/${id}`;
    const checked = await call(path, { body: { fingerprintEventId: event(network) }, cookie, network });
    return { path, checked };
  }

  async function openCheckedApp(cookie: string, network: Network) {
    const { path, checked } = await verifyOpening(await authorize(standard, cookie, network), cookie, network);
    expect(await checked.json()).toMatchObject({ state: "ready" });
    return call(`${path}/resume`, { cookie, network, headers: { accept: "text/html" } });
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
    expect(Date.parse(row!.expires_at) - Date.parse(row!.created_at)).toBe((reason === "trusted_device" ? 90 : 30) * 86400_000);
    expect(await (await call("/api/security/step-up/challenge", { cookie, network })).json()).toEqual({ required: false, state: "none" });
    const issued = await openCheckedApp(cookie, network);
    expect(issued.status).toBe(302);
    const callback = new URL(issued.headers.get("Location")!);
    expect(callback.origin + callback.pathname).toBe("https://rp.test/callback");
    expect(callback.searchParams.get("code")).toBeTruthy();
    const denied = await verifyOpening(await authorize(sensitive, cookie, network), cookie, network);
    expect(await denied.checked.json()).toMatchObject({ state: "mfa_required" });
    expect((await call(`${denied.path}/resume`, { cookie, network })).status).toBe(409);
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
    unenrolledId = await activate(unenrolled);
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
    expect((await device("device-A"))!.last_seen_at).toBe(priorSeen);
  });

  describe("trust after sign-in", () => {
    const path = "/api/security/session-trust";
    const network = { ip: isp };
    const consent = { trust: true };
    const deadline = (token: string) => db.prepare('SELECT createdAt, expiresAt, lifetimeTrustDeviceId AS trustedDeviceId FROM "session" WHERE token = ?')
      .bind(token).first<{ createdAt: string; expiresAt: string; trustedDeviceId: string | null }>();
    beforeEach(() => { env = { ...env, FINGERPRINT_BLOCK_SIGN_IN: "false", SESSION_IDLE_DAYS: "1", SESSION_MAX_DAYS: "7", SESSION_TRUSTED_DAYS: "14", SESSION_TRUSTED_IDLE_DAYS: "7" }; });

    test("one answer persists this session, never supplies an unverified factor, and revocation restores the original deadline", async () => {
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const first = (await deadline(token))!;
      expect(Date.parse(first.expiresAt) - Date.parse(first.createdAt)).toBe(86400_000);
      expect(await (await call(path, { cookie, network })).json()).toMatchObject({ offer: true, trusted: false, trustedDays: 14 });
      expect((await call(path, { cookie, network, body: consent, headers: { origin: "https://other.test" } })).status).toBe(403);
      expect((await call(path, { cookie, network, body: { trust: false } })).status).toBe(400);
      const accepted = await call(path, { cookie, network, body: consent });
      expect(accepted.status).toBe(200);
      const granted = (await deadline(token))!;
      expect(await accepted.json()).toEqual({ trusted: true, trustedDays: 14, trustedIdleDays: 7, expiresAt: granted.expiresAt });
      for (const name of ["session_token", "dont_remember"]) {
        expect(accepted.headers.getSetCookie().find(line => line.startsWith(`better-auth.${name}=`))).toMatch(/Max-Age=1209(599|600)/i);
      }
      expect(await (await call(path, { cookie, network })).json()).toMatchObject({ offer: false, trusted: true });
      expect((await call(path, { cookie, network, body: consent })).status).toBe(409);
      expect(await db.prepare("SELECT mfa_verified FROM trusted_devices").first()).toEqual({ mfa_verified: 0 });
      expect(await db.prepare("SELECT outcome FROM audit_events WHERE request_path = ? AND event_type = 'authentication.trusted_device.enroll'")
        .bind(path).first()).toEqual({ outcome: "success" });
      expect(await db.prepare("SELECT title FROM user_notifications WHERE user_id = ? AND kind = 'security_account'")
        .bind(unenrolledId).first()).toEqual({ title: "신뢰 기기가 등록되었습니다" });
      expect(await evaluateAdaptiveMfaExemption(env, { userId: unenrolledId, request: at(network), trustedDeviceId: granted.trustedDeviceId })).toMatchObject({ exempt: false });
      await recordAdaptiveMfaExemption(env, token, unenrolledId, { reason: "trusted_device", sourceId: granted.trustedDeviceId });
      expect(await hasAdaptiveMfaExemption(env, token, unenrolledId, at(network))).toBeFalse();
      const next = await login(unenrolled, network);
      const nextToken = (await next.json() as { token: string }).token;
      const deviceExpiry = await db.prepare("SELECT expires_at FROM trusted_devices").first<string>("expires_at");
      expect((await deadline(nextToken))!.expiresAt).toBe(deviceExpiry!);
      expect(next.headers.getSetCookie().find(line => line.includes("session_token="))).toContain("Max-Age=");
      await h.passwordProof(token, unenrolledId);
      const revoked = await call(`/api/security/trusted-devices/${granted.trustedDeviceId}`, { cookie, network, body: {} }, "DELETE");
      expect(await revoked.json()).toEqual({ status: true, revoked: 1 });
      expect(await deadline(token)).toEqual(first);
      const restored = (await deadline(nextToken))!;
      expect(Date.parse(restored.expiresAt) - Date.parse(restored.createdAt)).toBe(86400_000);
    });

    test("only this sign-in from the same address and browser, after all challenges, may grant trust", async () => {
      const signed = await login(employee, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const post = () => call(path, { cookie, network, body: consent });
      expect((await post()).status).toBe(409);
      expect((await call(SESSION_APP_PATH, { cookie, network, body: {} })).status).toBe(409);
      const verified = await call("/api/auth/two-factor/verify-totp", { cookie, network, body: { code: await totpNow(employeeSecret) } });
      expect(verified.status).toBe(200);
      expect((await call(SESSION_APP_PATH, { cookie, network, body: {} })).status).toBe(200);
      expect((await call(path, { cookie, network: { ip: office }, body: consent })).status).toBe(409);
      expect((await call(path, { cookie, network, body: consent, headers: { "user-agent": "other" } })).status).toBe(409);
      expect((await post()).status).toBe(200);
      expect(await db.prepare("SELECT mfa_verified FROM trusted_devices").first()).toEqual({ mfa_verified: 1 });
      const before = (await deadline(token))!;
      await db.prepare("UPDATE trusted_devices SET expires_at = '2000-01-01'").run();
      expect(await deadline(token)).toEqual({ ...before, trustedDeviceId: null });
    });

    test("trust enrolled after the app grant preserves the app deadline on revocation", async () => {
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const initial = (await deadline(token))!;
      const appExpiry = new Date(Date.parse(initial.createdAt) + 7 * 86400_000).toISOString();
      const app = await call(SESSION_APP_PATH, { cookie, network, body: {} });
      expect(app.status).toBe(200);
      expect(await app.json()).toEqual({ expiresAt: appExpiry });
      const accepted = await call(path, { cookie, network, body: consent });
      expect(accepted.status).toBe(200);
      const trusted = (await deadline(token))!;
      expect(await accepted.json()).toEqual({ trusted: true, trustedDays: 14, trustedIdleDays: 7, expiresAt: appExpiry });

      await h.passwordProof(token, unenrolledId);
      const revoked = await call(`/api/security/trusted-devices/${trusted.trustedDeviceId}`, { cookie, network, body: {} }, "DELETE");
      expect(await revoked.json()).toEqual({ status: true, revoked: 1 });
      expect(await deadline(token)).toEqual({ ...initial, expiresAt: appExpiry });
    });

    test("the app outlasts an earlier trust record and supplies the fallback if trust expires early", async () => {
      const first = await login(unenrolled, network);
      expect((await call(path, { cookie: cookieOf(first), network, body: consent })).status).toBe(200);
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const trusted = (await deadline(token))!;
      expect(trusted.trustedDeviceId).toBeString();
      const appExpiry = new Date(Date.parse(trusted.createdAt) + 7 * 86400_000).toISOString();
      expect(Date.parse(trusted.expiresAt)).toBeLessThan(Date.parse(appExpiry));
      const app = await call(SESSION_APP_PATH, { cookie, network, body: {} });
      expect(app.status).toBe(200);
      expect(await app.json()).toEqual({ expiresAt: appExpiry });
      expect(await deadline(token)).toEqual({ ...trusted, expiresAt: appExpiry });

      await db.prepare("UPDATE trusted_devices SET expires_at = '2000-01-01' WHERE id = ?").bind(trusted.trustedDeviceId).run();
      expect(await deadline(token)).toEqual({ ...trusted, expiresAt: appExpiry, trustedDeviceId: null });
      expect(await (await call("/api/auth/get-session", { cookie, network })).json()).toMatchObject({ session: { expiresAt: appExpiry } });
    });

    test.each([true, false])("the enhanced pair applies whether the app grant comes first (%s)", async appFirst => {
      env.SESSION_TRUSTED_DAYS = "90";
      env.SESSION_TRUSTED_IDLE_DAYS = "30";
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const initial = (await deadline(token))!;
      const expiresAt = new Date(Date.parse(initial.createdAt) + 30 * 86400_000).toISOString();
      const app = () => call(SESSION_APP_PATH, { cookie, network, body: {} });
      const trust = () => call(path, { cookie, network, body: consent });
      const first = await (appFirst ? app() : trust());
      expect(first.status).toBe(200);
      const second = await (appFirst ? trust() : app());
      expect(second.status).toBe(200);
      expect(await second.json()).toMatchObject({ expiresAt });
      expect(await deadline(token)).toEqual({ ...initial, expiresAt, trustedDeviceId: expect.any(String) });
      await db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(unenrolledId).run();
      expect(await deadline(token)).toEqual({ ...initial, expiresAt });
    });

    test("verified trust and its adaptive exemption slide with use and stop at the grant cap", async () => {
      env = { ...env, SESSION_TRUSTED_DAYS: "90", SESSION_TRUSTED_IDLE_DAYS: "30" };
      const signed = await login(employee, network);
      const firstCookie = cookieOf(signed);
      expect((await call("/api/auth/two-factor/verify-totp", { cookie: firstCookie, network, body: { code: await totpNow(employeeSecret) } })).status).toBe(200);
      expect((await call(path, { cookie: firstCookie, network, body: consent })).status).toBe(200);
      const next = await login(employee, network);
      const cookie = cookieOf(next);
      const { token, stepUpChallenge } = await next.json() as { token: string; stepUpChallenge?: unknown };
      expect(stepUpChallenge).toBeUndefined();
      const readTrust = () => db.prepare("SELECT created_at, last_seen_at, expires_at, absolute_expires_at FROM trusted_devices WHERE user_id = ?")
        .bind(employeeId).first<{ created_at: string; last_seen_at: string; expires_at: string; absolute_expires_at: string }>();
      const grant = (await readTrust())!;
      const initial = (await deadline(token))!;
      const day = 86400_000;
      const start = Date.parse(grant.created_at);
      const use = () => call(SESSION_USE_PATH, { cookie, network }, "POST");
      try {
        for (const days of [20, 40, 60, 80]) {
          const useTime = new Date(start + days * day);
          setSystemTime(useTime);
          expect((await use()).status).toBe(204);
          const active = (await readTrust())!;
          expect(active.last_seen_at).toBe(useTime.toISOString());
          expect(active.absolute_expires_at).toBe(grant.absolute_expires_at);
          expect(Date.parse(active.expires_at)).toBe(start + Math.min(days + 30, 90) * day);
          expect((await deadline(token))!.expiresAt).toBe(active.expires_at);
          expect(await hasAdaptiveMfaExemption(env, token, employeeId, at(network))).toBeTrue();
        }
        expect((await deadline(token))!.createdAt).toBe(initial.createdAt);
        setSystemTime(new Date(start + 90 * day + 1000));
        expect(await hasAdaptiveMfaExemption(env, token, employeeId, at(network))).toBeFalse();
        expect((await use()).status).toBe(401);
      } finally {
        setSystemTime();
      }
    });

    test("revocation recomputes ordinary idle expiry from last use and ends the session if it has passed", async () => {
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      expect((await call(path, { cookie, network, body: consent })).status).toBe(200);
      const initial = (await deadline(token))!;
      const usedAt = Date.parse(initial.createdAt) + 2 * 86400_000;
      try {
        setSystemTime(new Date(usedAt));
        expect((await call(SESSION_USE_PATH, { cookie, network }, "POST")).status).toBe(204);
        setSystemTime(new Date(usedAt + 2 * 86400_000));
        await db.prepare("UPDATE trusted_devices SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), initial.trustedDeviceId).run();
        expect(await deadline(token)).toMatchObject({ expiresAt: new Date(usedAt + 86400_000).toISOString(), trustedDeviceId: null });
        expect((await call(SESSION_USE_PATH, { cookie, network }, "POST")).status).toBe(401);
      } finally {
        setSystemTime();
      }
    });

    test("session network enforcement also applies to the app grant", async () => {
      env = { ...env, SESSION_BINDING_MODE: "enforce", SESSION_BINDING_NETWORK: "asn_and_ip" };
      const signed = await login(unenrolled, network);
      const { token } = await signed.json() as { token: string };
      expect(signed.status).toBe(200);
      const response = await call(SESSION_APP_PATH, { cookie: cookieOf(signed), network: { ip: office }, body: {} });
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ error: expect.stringContaining("network or location changed") });
      expect(await deadline(token)).toBeNull();
    });

    test("a trusted administrator gets the long deadline and still owes the second factor", async () => {
      const signed = await login(admin, network);
      const cookie = cookieOf(signed);
      expect((await call(path, { cookie, network, body: consent })).status).toBe(409);
      expect((await call("/api/auth/two-factor/verify-totp", { cookie, network, body: { code: await totpNow(adminSecret) } })).status).toBe(200);
      const accepted = await call(path, { cookie, network, body: consent });
      expect(accepted.status).toBe(200);
      const expiry = await db.prepare("SELECT expires_at FROM trusted_devices").first<string>("expires_at");
      const next = await login(admin, network);
      const body = await next.json() as { token: string };
      expect(body).toMatchObject({ stepUpChallenge: { required: true } });
      expect((await deadline(body.token))!.expiresAt).toBe(expiry!);
      expect(await db.prepare("SELECT 1 FROM session_adaptive_mfa_exemptions WHERE session_token = ?").bind(body.token).first()).toBeNull();
    });

    test("the offer does not survive new risk, impersonation, an old sign-in or an old device check", async () => {
      const signed = await login(unenrolled, network);
      const cookie = cookieOf(signed);
      const { token } = await signed.json() as { token: string };
      const post = () => call(path, { cookie, network, body: consent });
      expect(await (await call(path, { cookie, network })).json()).toMatchObject({ offer: true });
      await db.prepare(`UPDATE device_check_signals SET reasons = '["vpn_detected"]'`).run();
      expect((await post()).status).toBe(403);
      await db.prepare("UPDATE device_check_signals SET reasons = '[]', verdict = 'deny'").run();
      expect((await post()).status).toBe(403);
      await db.prepare("UPDATE device_check_signals SET verdict = 'allow'").run();
      await db.prepare('UPDATE "session" SET impersonatedBy = ? WHERE token = ?').bind(employeeId, token).run();
      expect((await post()).status).toBe(409);
      const old = new Date(Date.now() - 610_000).toISOString();
      await db.prepare('UPDATE "session" SET createdAt = ?, impersonatedBy = NULL WHERE token = ?').bind(old, token).run();
      expect((await post()).status).toBe(409);
      await db.prepare('UPDATE "session" SET createdAt = ? WHERE token = ?').bind(new Date().toISOString(), token).run();
      await db.prepare("UPDATE device_check_signals SET checked_at = ?").bind(old).run();
      expect((await post()).status).toBe(409);
      expect(await db.prepare("SELECT id FROM trusted_devices").first()).toBeNull();
    });
  });

  describe("why the second factor is asked for, where the device check only watches", () => {
    beforeEach(() => { env.FINGERPRINT_BLOCK_SIGN_IN = "false"; });
    const asked = async (network: Network) => {
      const signed = await login(employee, network);
      expect(signed.status).toBe(200);
      const body = await signed.json() as { token: string; stepUpChallenge: { ui: { description: string } } };
      const { stepUpChallenge } = body;
      const { reasons } = await getStepUpChallenge(env, body.token, true);
      // The same again for the page that is opened later.
      const pending = await (await call("/api/security/step-up/challenge", { cookie: cookieOf(signed), network })).json();
      expect(pending).toMatchObject({ required: true, ui: { description: stepUpChallenge.ui.description } });
      for (const response of [body, pending]) {
        const wire = JSON.stringify(response);
        expect(wire).not.toContain('"reasons"');
        expect(wire).not.toContain('"trustable"');
        for (const reason of reasons) expect(wire).not.toContain(reason);
      }
      return { ...stepUpChallenge, reasons };
    };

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
    });
    test("without an event nothing is known of the device, and nothing is offered", async () => {
      const { reasons } = await asked({ ip: isp, signals: { event_id: "another" } });
      expect(reasons.slice(1)).toEqual(["invalid_event"]);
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
      const stopped = await verifyOpening(await authorize(standard, cookie, network), cookie, network);
      const opening = await stopped.checked.json();
      expect(opening).toMatchObject({ state: "mfa_required", session: true, bindFactor: false });
      expect(opening).not.toHaveProperty("reasons");
      expect((await call(`${stopped.path}/resume`, { cookie, network })).status).toBe(409);
      expect(await exempt(token)).toBeNull();
      expect(await (await call("/api/auth/get-session", { cookie, network })).json()).toMatchObject({ user: { id: employeeId } });
      const pending = await (await call("/api/security/step-up/challenge", { cookie, network })).json();
      expect(pending).toMatchObject({ required: true });
      expect(pending).not.toHaveProperty("reasons");
      expect((await getStepUpChallenge(env, token, true)).reasons).toEqual(["mfa_enrolled"]);
      const verified = await call("/api/auth/two-factor/verify-totp", { cookie, network, body: { code: await totpNow(employeeSecret) } });
      expect(verified.status).toBe(200);
      const opened = await call(`${stopped.path}/resume`, { cookie: cookieOf(verified) || cookie, network, headers: { accept: "text/html" } });
      expect(new URL(opened.headers.get("location")!, ORIGIN).searchParams.get("code")).toBeTruthy();
    }
    const opens = async (cookie: string, network: Network) =>
      expect(new URL((await openCheckedApp(cookie, network)).headers.get("location")!, ORIGIN).searchParams.get("code")).toBeTruthy();

    test("away from the company network it is over, also after coming back", async () => {
      const { token, cookie } = await signIn({ ip: office });
      expect(await exempt(token)).toEqual({ reason: "corporate_network", source_id: "office" });
      await opens(cookie, { ip: "203.0.113.200" });
      const away = { ip: isp };
      const blocked = await verifyOpening(await authorize(standard, cookie, away), cookie, away);
      expect(await blocked.checked.json()).toMatchObject({ state: "mfa_required" });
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
    const body = await signed.json() as { token: string };
    expect(body).toMatchObject({ stepUpChallenge: { required: true } });
    expect(JSON.stringify(body)).not.toContain(reason);
    expect((await getStepUpChallenge(env, body.token, true)).reasons).toContain(reason);
    expect(await device("device-A")).toEqual({ revoked_at: null, last_seen_at: priorSeen });
  });

  async function seedObservation(country: string) {
    const digest = await digestVisitorId(env, "device-A");
    await db.prepare(`INSERT INTO auth_device_observations (id,user_id,visitor_digest,network_digest,country_code,occurred_at)
      VALUES (?, ?, ?, 'prior-network', ?, ?)`).bind(crypto.randomUUID(), employeeId, digest, country, new Date(Date.now() - 60000).toISOString()).run();
  }

  test("a denied app opening keeps the detection in storage even when the check was also inconclusive", async () => {
    const network = { ip: isp };
    const signed = await login(employee, network);
    expect(signed.status).toBe(200);
    const cookie = cookieOf(signed);
    const attempted = await verifyOpening(await authorize(standard, cookie, network), cookie, {
      ...network, confidence: 0.3, signals: { bot: "bad" },
    });
    expect(attempted.checked.status).toBe(403);
    const refusal = { state: "denied", error: "device_risk_denied" };
    expect(await attempted.checked.json()).toEqual(refusal);
    expect(await (await call(attempted.path, { cookie, network })).json()).toEqual(refusal);
    const stored = await db.prepare("SELECT reasons FROM app_openings WHERE id = ?").bind(attempted.path.split("/").pop()).first<{ reasons: string }>();
    expect(JSON.parse(stored!.reasons)).toEqual(expect.arrayContaining(["device_risk_denied", "bot_detected", "low_identification_confidence"]));
  });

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

  describe("the owner is told how a risky sign-in ended", () => {
    const tor = { ip_blocklist: { tor_node: true } };
    const risky: Network = { ip: isp, signals: tor };
    let mails: Array<{ subject: string; text: string }>, texts: string[];
    beforeEach(async () => {
      await settled();
      mails = []; texts = [];
      const provider = globalThis.fetch;
      globalThis.fetch = (async (input, init) => {
        if (String(input) !== "https://sms.test/hook") return provider(input as never, init);
        texts.push(JSON.stringify(JSON.parse(String(init?.body)))); return new Response("ok");
      }) as typeof fetch;
      env = { ...env, MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@auth.test", SMS_PROVIDER: "webhook", MFA_SMS_WEBHOOK_URL: "https://sms.test/hook",
        EMAIL: { async send(mail: { subject: string; text: string }) { mails.push(mail); return { messageId: "m" }; } } } as unknown as Env;
      await db.prepare('UPDATE "user" SET "phoneNumber" = \'01012345678\', "phoneNumberVerified" = 1 WHERE id = ?').bind(employeeId).run();
      await db.prepare("DELETE FROM login_history").run();
      await db.prepare("DELETE FROM sign_out_links").run();
    });
    const subjects = async () => { await settled(); return mails.map(({ subject }) => subject); };

    test("the password alone is held back; with the authenticator app it goes through, is mailed and texted, and ends with one press", async () => {
      await trust("device-A");
      const held = await login(employee, risky);
      expect(await held.json()).toMatchObject({ code: "authenticator_required" });
      expect(await subjects()).toEqual(["위험한 네트워크에서 내 계정에 로그인을 시도했어요"]);
      expect(mails[0]!.text).toContain("아직 계정에는 접속되지 않았어요");
      expect(mails[0]!.text).toContain("등록된 기기 · device-A");
      expect(texts).toEqual([]);

      const signed = await login(employee, risky, risky, await totpNow(employeeSecret));
      expect(signed.status).toBe(200);
      const cookie = cookieOf(signed);
      expect((await subjects()).slice(1)).toEqual(["위험한 네트워크에서 내 계정에 로그인했어요"]);
      const { text } = mails[1]!;
      for (const part of ["198.51.100.88 (AS4766)", "비밀번호 + 인증 앱", "아직 접속해 있을 수 있어요"]) expect(text).toContain(part);
      expect(text).not.toContain("막았어요");
      const token = text.match(/\/sign-out#([A-Za-z0-9_-]{22})/)![1]!;
      expect(texts).toHaveLength(1);
      // The text has the short link of the same incident.
      const code = (JSON.parse(texts[0]!) as { text: string }).text.match(/\/t\/([2-9A-HJ-NP-Z]{8})$/)![1]!;
      expect((await db.prepare("SELECT kind FROM user_notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1").bind(employeeId).first<{ kind: string }>())!.kind).toBe("risky_login_succeeded");

      expect(await (await call("/api/auth/get-session", { cookie, network: risky })).json()).not.toBeNull();
      expect((await call("/api/sign-out-link", { body: { code } })).status).toBe(200);
      expect(await db.prepare('SELECT 1 FROM "session" WHERE "userId" = ?').bind(employeeId).first()).toBeNull();
      expect(await (await call("/api/sign-out-link", { body: { token } })).json()).toEqual({ ok: true, again: true });
    });

    test("every success is told, also right after another", async () => {
      for (let time = 0; time < 2; time++) expect((await login(employee, risky, risky, await totpNow(employeeSecret))).status).toBe(200);
      expect(await subjects()).toEqual(["위험한 네트워크에서 내 계정에 로그인했어요", "위험한 네트워크에서 내 계정에 로그인했어요"]);
    });

    test("an account without the app is refused and told so, once an hour", async () => {
      const id = (await db.prepare('SELECT id FROM "user" WHERE email = ?').bind(unenrolled).first<{ id: string }>())!.id;
      for (let time = 0; time < 2; time++) await assertDenied(await login(unenrolled, risky));
      expect(await subjects()).toEqual(["위험한 네트워크의 로그인을 막았어요"]);
      expect(mails[0]!.text).toContain("등록되지 않은 기기 · ");
      expect((await db.prepare("SELECT count(*) AS n FROM user_notifications WHERE user_id = ?").bind(id).first<{ n: number }>())!.n).toBe(1);
    });

    test("where the check only watches, it has not signed in until the second factor is answered", async () => {
      env.FINGERPRINT_BLOCK_SIGN_IN = "false";
      const signed = await login(employee, risky);
      const cookie = cookieOf(signed);
      expect(await signed.json()).toMatchObject({ stepUpChallenge: { required: true } });
      expect(await subjects()).toEqual(["위험한 네트워크에서 내 계정에 로그인을 시도했어요"]);
      expect((await call("/api/auth/two-factor/verify-totp", { cookie, network: risky, body: { code: await totpNow(employeeSecret) } })).status).toBe(200);
      expect((await subjects()).slice(1)).toEqual(["위험한 네트워크에서 내 계정에 로그인했어요"]);
      expect(mails[1]!.text).toContain("198.51.100.88 (AS4766)");
      expect(texts).toHaveLength(1);
    });

    test("leaving the device check out does not go unseen: told once per address, and again after the owner signed out", async () => {
      const app = async (ip: string, eventId: string | null) => { expect((await login(employee, { ip }, { ip }, await totpNow(employeeSecret), eventId)).status).toBe(200); return subjects(); };
      const title = "확인하지 못한 기기에서 내 계정에 로그인했어요";
      expect(await app(isp, null)).toEqual([title]);
      expect(texts).toHaveLength(1);
      expect(await app(isp, "made-up")).toEqual([title]);
      expect(await app("198.51.100.99", null)).toEqual([title, title]);
      expect((await call("/api/sign-out-link", { body: { token: mails[0]!.text.match(/\/sign-out#([\w-]{22})/)![1] } })).status).toBe(200);
      // One code is good for three tries; the counters are not what is tested here.
      await db.prepare("DELETE FROM fingerprint_lookup_limits").run();
      expect(await app(isp, null)).toEqual([title, title, title]);
    });

    test("past ten a day a success is told once an hour, and at once again after the owner signed out", async () => {
      const add = (minutesAgo: number) => db.prepare("INSERT INTO user_notifications (id, user_id, kind, title, body, created_at) VALUES (?, ?, 'risky_login_succeeded', 't', 'b', ?)")
        .bind(crypto.randomUUID(), employeeId, new Date(Date.now() - minutesAgo * 60_000).toISOString()).run();
      const enter = async () => { await login(employee, risky, risky, await totpNow(employeeSecret)); return (await subjects()).length; };
      for (let n = 0; n < 10; n++) await add(61 + n);
      expect([await enter(), await enter()]).toEqual([1, 1]);
      expect((await call("/api/sign-out-link", { body: { token: mails[0]!.text.match(/\/sign-out#([\w-]{22})/)![1] } })).status).toBe(200);
      expect(await enter()).toBe(2);
    });

    test("a mail provider that hangs does not hold up the sign-in", async () => {
      env = { ...env, EMAIL: { send: () => new Promise(() => {}) } } as unknown as Env;
      const signed = await login(employee, risky, risky, await totpNow(employeeSecret));
      behind = [];
      expect(signed.status).toBe(200);
    });

    test("where the check only watches: a crowd of findings or a lapsed challenge does not lose the risk", async () => {
      env.FINGERPRINT_BLOCK_SIGN_IN = "false";
      const crowd: Network = { ip: isp, datacenter: true, signals: { virtual_machine: true, vpn: true, proxy: true, privacy_settings: true } };
      const cookie = cookieOf(await login(employee, crowd));
      expect(await subjects()).toEqual(["서버용 네트워크에서 내 계정에 로그인을 시도했어요"]);
      await db.prepare("UPDATE session_step_up_requirements SET challenge_expires_at = ? WHERE user_id = ?").bind(priorSeen, employeeId).run();
      expect(await (await call("/api/security/step-up/challenge", { cookie, network: crowd })).json()).toMatchObject({ required: true });
      expect((await call("/api/auth/two-factor/verify-totp", { cookie, network: crowd, body: { code: await totpNow(employeeSecret) } })).status).toBe(200);
      expect((await subjects()).slice(1)).toEqual(["서버용 네트워크에서 내 계정에 로그인했어요"]);
    });

    test("an ordinary sign-in raises none of it", async () => {
      expect((await login(employee, { ip: isp }, { ip: isp }, await totpNow(employeeSecret))).status).toBe(200);
      expect([await subjects(), texts]).toEqual([[], []]);
    });
  });

  test.each([true, false])("enforced country and ASN drift revokes the linked device with Fingerprint history (%s)", async (withHistory) => {
    env = { ...env, SESSION_BINDING_MODE: "enforce", SESSION_BINDING_GEOIP: "country", SESSION_BINDING_NETWORK: "asn" };
    await trust("device-A");
    await trust("device-B");
    const signed = await login(employee, { ip: isp, country: "KR", asn: 4766 });
    expect(signed.status).toBe(200);
    if (!withHistory) {
      const { token } = await signed.clone().json() as { token: string };
      await db.prepare("UPDATE session_network_bindings SET visitor_digest = NULL WHERE session_token = ?").bind(token).run();
      await db.prepare("UPDATE login_history SET visitor_digest = NULL WHERE user_id = ?").bind(employeeId).run();
    }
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
