/** A custom authorization server asks of a signed-in browser everything WorkPass's own one does. */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { bindSessionNetwork } from "../../src/security/session-geo-binding";
import { openStepUpChallenge } from "../../src/security/step-up";
import { generatePKCEPair } from "./oidc-crypto";
import { ORIGIN, PASSWORD, startApp } from "./oidc-harness";

const CALLBACK = "https://billing.client.test/callback";
const SEOUL = { latitude: "37.5700", longitude: "126.9800", country: "KR", city: "Seoul", asn: 4766 };
const BUSAN = { latitude: "35.1796", longitude: "129.0756", country: "KR", city: "Busan", asn: 4766 };
const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
let app: Awaited<ReturnType<typeof startApp>>;
let env: Record<string, unknown>;
let adminCookie = "", clientId = "", userId = "", cookie = "", token = "";
const run = (sql: string, ...values: any[]) => app.sqlite.query(sql).run(...values);
const cookies = () => [...app.jar].map(([key, value]) => `${key}=${value}`).join("; ");

function send(path: string, { cf = SEOUL, as = cookie, body, method }: { cf?: Record<string, unknown>; as?: string; body?: unknown; method?: string } = {}) {
  const request = new Request(ORIGIN + path, {
    method: method ?? (body === undefined ? "GET" : "POST"), body: body === undefined ? undefined : JSON.stringify(body),
    headers: { cookie: as, origin: ORIGIN, accept: "text/html", "sec-fetch-mode": "navigate", "content-type": "application/json", "cf-connecting-ip": "198.51.100.7" },
  });
  Object.defineProperty(request, "cf", { value: cf });
  return mod.fetch(request, app.env, execution);
}
async function authorize(over: Record<string, string> = {}, cf?: Record<string, unknown>) {
  const { challenge } = await generatePKCEPair();
  const path = `/oauth2/billing/authorize?${new URLSearchParams({
    client_id: clientId, redirect_uri: CALLBACK, response_type: "code", scope: "openid", state: "s", code_challenge: challenge, code_challenge_method: "S256", ...over,
  })}`;
  const response = await send(path, { cf });
  const to = response.headers.get("location") ? new URL(response.headers.get("location")!, ORIGIN) : null;
  return { path, status: response.status, to, error: to?.searchParams.get("error") ?? null, code: to?.origin + to!?.pathname === CALLBACK && Boolean(to?.searchParams.get("code")) };
}
const silent = { prompt: "none" };

beforeAll(async () => {
  app = await startApp();
  env = app.env as unknown as Record<string, unknown>;
  adminCookie = cookies();
  clientId = (await app.makeApp("billing-app", CALLBACK)).clientId;
  expect((await send("/api/admin/authorization-servers", { as: adminCookie, body: { name: "Billing", slug: "billing", audiences: ["https://billing.test"], scopes: ["openid"] } })).status).toBe(201);
  expect((await send("/api/admin/authorization-servers/billing/policies", { as: adminCookie, body: { name: "all", allowedClientIds: [clientId], allowedGroupIds: [], allowedGrants: ["authorization_code"] } })).status).toBe(201);
  const created = await app.call("/api/auth/admin/create-user", { name: "Person", email: "person@handoff.test", password: PASSWORD, role: "user" });
  userId = ((await created.json()) as { user: { id: string } }).user.id;
});
afterAll(() => app?.sqlite.close());
beforeEach(async () => {
  for (const key of ["MFA_REQUIRE", "FINGERPRINT_BLOCK_SIGN_IN", "FINGERPRINT_SERVER_API_KEY", "FINGERPRINT_PUBLIC_API_KEY", "SESSION_BINDING_MODE", "SESSION_BINDING_NETWORK"]) delete env[key];
  run("UPDATE applications SET enabled = 1");
  run("DELETE FROM app_access_policies");
  run("DELETE FROM mfa_hotp_tokens");
  app.jar.clear();
  expect((await app.call("/api/auth/sign-in/email", { email: "person@handoff.test", password: PASSWORD })).status).toBe(200);
  cookie = cookies();
  token = decodeURIComponent([...app.jar].find(([key]) => key.includes("session_token"))![1]).split(".")[0]!;
});
const holdFactor = () => run("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('t', ?, 'key', 'x', 1, 'x')", userId);

describe("an authorization request to a custom server", () => {
  test("still answers an ordinary person", async () => {
    expect(await authorize()).toMatchObject({ status: 302, code: true });
    expect(await authorize(silent)).toMatchObject({ status: 302, code: true });
  });

  test("is refused for an app that is switched off here", async () => {
    run("UPDATE applications SET enabled = 0 WHERE binding = ?", clientId);
    expect(await authorize()).toMatchObject({ code: false, error: "access_denied" });
  });

  test("asks for the second factor the person holds, and comes back", async () => {
    holdFactor();
    const { path, to, code } = await authorize();
    expect(code).toBeFalse();
    expect([to!.pathname, to!.searchParams.get("redirect")]).toEqual(["/auth/login", path]);
    expect(await authorize(silent)).toMatchObject({ code: false, error: "interaction_required" });
    expect(await recordSessionMfaProof(app.env, token, userId, "hotp")).toBeTrue();
    expect(await authorize()).toMatchObject({ code: true });
  });

  test("does not send someone round in circles who has no factor to show", async () => {
    env.MFA_REQUIRE = "everyone";
    expect(await authorize()).toMatchObject({ code: false, error: "access_denied" });
  });

  test("waits for an open challenge and for the app's own second factor", async () => {
    run("INSERT INTO app_access_policies (subject, require_mfa, updated_by, updated_at) VALUES (?, 1, 'x', 'x')", `oidc:${clientId}`);
    expect(await authorize()).toMatchObject({ code: false, error: "access_denied" });
    expect(await recordSessionMfaProof(app.env, token, userId, "totp")).toBeTrue();
    expect(await authorize()).toMatchObject({ code: true });
    expect(await openStepUpChallenge({ env: app.env, sessionToken: token, userId, reasons: ["vpn_detected"], requestPath: "/" })).toBeTrue();
    expect((await authorize()).to!.pathname).toBe("/auth/login");
    expect(await authorize(silent)).toMatchObject({ code: false, error: "interaction_required" });
  });

  test("follows the place rules", async () => {
    const policy = (mode: string, signal: string) => send("/api/admin/location/policy", { as: adminCookie, method: "PUT", body: { mode, signal, networkMarginKm: 30, maxAccuracyM: 1000, exemptGroups: [] } });
    expect((await send("/api/admin/location/places", { as: adminCookie, body: { name: "서울", latitude: 37.5665, longitude: 126.978, radiusM: 500 } })).status).toBeLessThan(300);
    expect((await policy("enforce", "network")).status).toBe(200);
    try {
      expect(await authorize({}, SEOUL)).toMatchObject({ code: true });
      expect(await authorize({}, BUSAN)).toMatchObject({ code: false, error: "access_denied" });
      expect((await policy("enforce", "network_or_browser")).status).toBe(200);
      const { path, to } = await authorize({}, BUSAN);
      expect([to!.pathname, to!.searchParams.get("redirect")]).toEqual(["/location", path]);
      expect(await authorize(silent, BUSAN)).toMatchObject({ code: false, error: "interaction_required" });
    } finally {
      expect((await policy("off", "network")).status).toBe(200);
    }
  });

  test("checks the device where devices are checked", async () => {
    Object.assign(env, { FINGERPRINT_SERVER_API_KEY: "test", FINGERPRINT_PUBLIC_API_KEY: "public", FINGERPRINT_BLOCK_SIGN_IN: "true" });
    const { path, to } = await authorize();
    expect([to!.pathname, to!.searchParams.get("next")]).toEqual(["/verify-device", path]);
    expect(await authorize(silent)).toMatchObject({ code: false, error: "interaction_required" });
  });

  test("ends a session that moved to another network", async () => {
    Object.assign(env, { SESSION_BINDING_MODE: "enforce", SESSION_BINDING_NETWORK: "asn" });
    const at = { ...SEOUL, asn: 4766 };
    const seen = new Request(ORIGIN, { headers: { "cf-connecting-ip": "198.51.100.7" } });
    Object.defineProperty(seen, "cf", { value: at });
    expect(await bindSessionNetwork({ env: app.env, sessionToken: token, userId, request: seen })).toBeTrue();
    expect(await authorize({}, at)).toMatchObject({ code: true });
    expect(await authorize({}, { ...at, asn: 9318 })).toMatchObject({ status: 401, code: false });
    expect(app.sqlite.query('SELECT 1 FROM "session" WHERE token = ?').get(token)).toBeNull();
  });
});
