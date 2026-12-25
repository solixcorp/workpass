/**
 * Device authorization endpoint hardening: confidential clients authenticate,
 * requests are rate limited per address and per client (with one audit row
 * per refusal window, not per request), and a full client evicts its oldest
 * pending grant instead of refusing every new device.
 */

import { describe, expect, test } from "bun:test";
import { startApp } from "../oidc/oidc-harness";
import { createDeviceGrant, loadDeviceGrantByCode } from "../../src/oauth/device-flow";

const DEVICE = "/api/auth/oauth2/device/authorize";

async function deviceApp() {
  const app = await startApp({ ENABLE_DEVICE_FLOW: "true" });
  const tv = await app.makeApp("tv", "https://tv.example.com/callback", { applicationType: "native", grants: ["authorization_code", "device_code"] });
  const box = await app.makeApp("box", "https://box.example.com/callback", { applicationType: "web", grants: ["authorization_code", "device_code"] });
  expect(box.clientSecret).toBeTruthy();
  let address = 0;
  /** Each call comes from a fresh address unless one is given. */
  const authorize = (form: Record<string, string>, headers: Record<string, string> = {}) =>
    app.call(DEVICE, new URLSearchParams(form).toString(), {
      "Content-Type": "application/x-www-form-urlencoded", "cf-connecting-ip": `203.0.113.${(address++ % 250) + 1}`, ...headers,
    });
  return { ...app, tv, box, authorize };
}

const basic = (id: string, secret: string) => `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

describe("device authorization endpoint", () => {
  test("discovery leaves out the device endpoint when the feature is off", async () => {
    const app = await startApp({ ENABLE_DEVICE_FLOW: "false" });
    const metadata = await app.call("/.well-known/openid-configuration");
    expect(metadata.status).toBe(200);
    expect(await metadata.json()).not.toHaveProperty("device_authorization_endpoint");
    expect((await app.call(DEVICE, { client_id: "test", scope: "openid" })).status).toBe(404);
    expect((await app.call("/api/device/flow/verify", { user_code: "ZZZZ-ZZZZ" })).status).toBe(404);
  });

  test("the admin API accepts a public device-only client, adds offline access for refresh and shows request details", async () => {
    const app = await startApp({ ENABLE_DEVICE_FLOW: "true" });
    const cli = await app.makeApp("device-cli", "", {
      applicationType: "native", grants: ["device_code", "refresh_token"], redirectUris: [], scopes: ["openid", "profile", "email"],
    }, "Team CLI");
    expect(cli.clientSecret).toBeUndefined();
    const start = await app.call(DEVICE, new URLSearchParams({ client_id: cli.clientId, scope: "openid offline_access" }).toString(), {
      "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Team CLI/1.0 (Linux)",
    });
    expect(start.status).toBe(200);
    const grant = await start.json() as { user_code: string; expires_in: number; interval: number };
    expect(grant).toMatchObject({ expires_in: 600, interval: 5 });
    const details = await app.call("/api/device/flow/verify", { user_code: grant.user_code });
    expect(details.status).toBe(200);
    expect(details.headers.get("cache-control")).toBe("no-store");
    expect(await details.json()).toMatchObject({
      client_name: "Team CLI", scopes: ["openid", "offline_access"], request_context: { device: "Linux PC", city: null, country: null },
    });
  });

  test("the admin API accepts confidential device and CIBA clients without redirects", async () => {
    const app = await startApp({ ENABLE_DEVICE_FLOW: "true", ENABLE_CIBA: "true" });
    for (const grant of ["device_code", "ciba"]) {
      const response = await app.call("/api/admin/oidc-clients", {
        name: grant, applicationType: "web", redirectUris: [], scopes: ["openid"], grants: [grant], tokenEndpointAuthMethod: "client_secret_basic",
      });
      expect(response.status).toBe(201);
      const body = await response.json() as { client: object; clientSecret: string };
      expect(body.client).toMatchObject({ confidential: true, grants: [grant], redirectUris: [], scopes: ["openid"] });
      expect(Boolean(body.clientSecret)).toBe(true);
    }
  });

  test("app place rules refuse both a new device request and approval of an earlier one", async () => {
    const app = await deviceApp();
    const pending = await createDeviceGrant(app.env, app.tv.clientId, ["openid"]);
    app.sqlite.query(`INSERT INTO location_app_rules (subject, place_ids, mode)
      VALUES (?, '["no-allowed-place"]', 'enforce')`).run(`oidc:${app.tv.clientId}`);
    const start = await app.authorize({ client_id: app.tv.clientId, scope: "openid" });
    expect(start.status).toBe(403);
    expect(await start.json()).toEqual({ error: "access_denied", reason: "location_denied" });
    const answer = await app.call("/api/device/flow/approve", { user_code: pending.userCode });
    expect(answer.status).toBe(403);
    expect(await answer.json()).toEqual({ error: "access_denied", reason: "location_denied" });
    expect((await loadDeviceGrantByCode(app.env, pending.deviceCode))?.status).toBe("pending");
  });

  test("browser approval waits for the app-opening risk check", async () => {
    const app = await deviceApp();
    app.env.FINGERPRINT_BLOCK_SIGN_IN = "true";
    app.env.FINGERPRINT_SERVER_API_KEY = "test";
    app.env.FINGERPRINT_PUBLIC_API_KEY = "test";
    const grant = await createDeviceGrant(app.env, app.tv.clientId, ["openid"]);
    const held = await app.call("/api/device/flow/approve", { user_code: grant.userCode }, { "Sec-Fetch-Mode": "cors" });
    expect(held.status).toBe(428);
    const { verificationUrl } = await held.json() as { verificationUrl: string };
    const id = new URL(verificationUrl, app.env.AUTH_BASE_URL).searchParams.get("opening");
    const refused = await app.call(`/api/security/app-openings/${id}`, { fingerprintEventId: null });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ error: "device_risk_denied" });
    expect((await loadDeviceGrantByCode(app.env, grant.deviceCode))?.status).toBe("pending");
  });

  test("a confidential client must authenticate like at the token endpoint", async () => {
    const app = await deviceApp();
    expect((await app.authorize({ client_id: app.tv.clientId, scope: "openid" })).status).toBe(200);

    const bare = await app.authorize({ client_id: app.box.clientId, scope: "openid" });
    expect(bare.status).toBe(401);
    expect((await bare.json() as { error: string }).error).toBe("invalid_client");
    expect((await app.authorize({ scope: "openid" }, { Authorization: basic(app.box.clientId, "wrong") })).status).toBe(401);
    // The registered method is client_secret_basic: the secret in the body is refused.
    expect((await app.authorize({ client_id: app.box.clientId, client_secret: app.box.clientSecret!, scope: "openid" })).status).toBe(401);
    // A header that does not decode is invalid_client, not a server error.
    expect((await app.authorize({ scope: "openid" }, { Authorization: "Basic %%%not-base64" })).status).toBe(401);
    const good = await app.authorize({ scope: "openid" }, { Authorization: basic(app.box.clientId, app.box.clientSecret!) });
    expect(good.status).toBe(200);
    expect((await good.json() as { user_code: string }).user_code).toMatch(/^[A-Z]{4}-[A-Z]{4}$/);
  });

  test("one address is rate limited and audited once per window", async () => {
    const app = await deviceApp();
    const from = { "cf-connecting-ip": "198.51.100.7" };
    for (let index = 0; index < 30; index += 1) {
      expect((await app.authorize({ client_id: app.tv.clientId, scope: "openid" }, from)).status).toBe(200);
    }
    for (let index = 0; index < 5; index += 1) {
      const limited = await app.authorize({ client_id: app.tv.clientId, scope: "openid" }, from);
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    }
    // Another address is unaffected.
    expect((await app.authorize({ client_id: app.tv.clientId, scope: "openid" })).status).toBe(200);
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'authentication.device_flow.rate_limited'").get()).toEqual({ n: 1 });
  });

  test("one client is rate limited across addresses", async () => {
    const app = await deviceApp();
    for (let index = 0; index < 120; index += 1) {
      expect((await app.authorize({ client_id: app.tv.clientId, scope: "openid" })).status).toBe(200);
    }
    expect((await app.authorize({ client_id: app.tv.clientId, scope: "openid" })).status).toBe(429);
    // A different client keeps working.
    expect((await app.authorize({ scope: "openid" }, { Authorization: basic(app.box.clientId, app.box.clientSecret!) })).status).toBe(200);
  });

  test("a full client evicts its oldest pending grant instead of refusing", async () => {
    const app = await deviceApp();
    const codes: string[] = [];
    for (let index = 0; index < 25; index += 1) {
      const response = await app.authorize({ client_id: app.tv.clientId, scope: "openid" });
      expect(response.status).toBe(200);
      codes.push((await response.json() as { user_code: string }).user_code);
      await Bun.sleep(2); // distinct creation times, so "oldest" is well defined
    }
    const pending = app.sqlite.query("SELECT user_code AS code FROM oauth_device_grants WHERE client_id = ? AND status = 'pending'")
      .all(app.tv.clientId) as Array<{ code: string }>;
    expect(pending).toHaveLength(20);
    expect(pending.map((row) => row.code).sort()).toEqual(codes.slice(5).sort());
  });

  test("code lookups by one signed-in user are rate limited", async () => {
    const app = await deviceApp();
    for (let index = 0; index < 30; index += 1) {
      expect((await app.call("/api/device/flow/verify", { user_code: "BBBB-CCCC" })).status).toBe(404);
    }
    expect((await app.call("/api/device/flow/verify", { user_code: "BBBB-CCCC" })).status).toBe(429);
    expect((await app.call("/api/device/flow/approve", { user_code: "BBBB-CCCC" })).status).toBe(429);
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'authentication.device_flow.verify_failed'").get()).toEqual({ n: 30 });
  });
});
