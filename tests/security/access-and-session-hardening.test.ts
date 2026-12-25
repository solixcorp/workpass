import { expect, spyOn, test } from "bun:test";
import { createHmac } from "node:crypto";
import { checkOidcAccess } from "../../src/access/oidc-gate";
import {
  createAccessRequest, createRequestBinding, createRequestRule, hasActiveTemporalGrant,
  notifyAccessRequestEvent, reviewAccessRequest,
} from "../../src/access/requests";
import { createAuth } from "../../src/auth/config";
import worker from "../../src/index";
import { createCibaRequest, cibaPollIntervalViolated, loadCibaRequest, sha256Hex } from "../../src/oauth/ciba";
import { addApprovalDevice, PHONE } from "../oauth/ciba-device";
import { createDeviceGrant, deviceGrantPollIntervalViolated, loadDeviceGrantByCode } from "../../src/oauth/device-flow";
import { createConsumer, issueTemporaryToken } from "../../src/oauth1/store";
import { DEFAULT_LOCATION_POLICY, saveLocationPolicy } from "../../src/security/location-policy";
import { bindSessionNetwork } from "../../src/security/session-geo-binding";
import { openStepUpChallenge } from "../../src/security/step-up";
import { createSwaApplication, issueSwaGrant, setSwaApplicationEnabled } from "../../src/swa/applications";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";

const CALLBACK = "https://app.example.com/callback";
const EXECUTION = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
type TestApp = Awaited<ReturnType<typeof startApp>>;

function adminSession(app: TestApp) {
  const session = app.sqlite.query<{ token: string }, [string]>('SELECT token FROM "session" WHERE "userId" = ?').get(app.adminId);
  if (!session) throw new Error("Expected the test administrator to have a session");
  return { user: { id: app.adminId, role: "admin" }, session };
}

function authorizePath(clientId: string) {
  const params = new URLSearchParams({
    client_id: clientId, redirect_uri: CALLBACK, response_type: "code", scope: "openid",
    state: "state", code_challenge: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", code_challenge_method: "S256",
  });
  return `/api/auth/oauth2/authorize?${params}`;
}

function browserPost(app: TestApp, path: string, body: URLSearchParams, origin?: string) {
  const headers = new Headers({ cookie: [...app.jar].map(([key, value]) => `${key}=${value}`).join("; ") });
  if (origin !== undefined) headers.set("origin", origin);
  return worker.fetch(new Request(`${ORIGIN}${path}`, { method: "POST", headers, body, redirect: "manual" }), app.env, EXECUTION);
}

test("OIDC requires an enabled application even when the provider client is enabled", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const session = adminSession(app);
  expect(await checkOidcAccess(app.env, clientId, session)).toBeNull();
  app.sqlite.query("UPDATE applications SET enabled = 0 WHERE protocol = 'oidc' AND binding = ?").run(clientId);
  expect(app.sqlite.query('SELECT disabled FROM "oauthClient" WHERE clientId = ?').get(clientId)).toEqual({ disabled: 0 });
  const response = await checkOidcAccess(app.env, clientId, session);
  expect(response?.status).toBe(403);
  expect(await response?.json()).toEqual({ error: "access_denied", reason: "application_not_registered" });
});

test("OIDC denies a session with an open step-up challenge", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const session = adminSession(app);
  expect(await openStepUpChallenge({
    env: app.env, userId: app.adminId, sessionToken: session.session.token, reasons: ["risk"], requestPath: "/sign-in",
  })).toBe(true);
  const response = await checkOidcAccess(app.env, clientId, session);
  expect(response?.status).toBe(403);
  expect(await response?.json()).toEqual({ error: "access_denied", reason: "step_up_required" });
});

// What the sign-in page reads to ask for the second factor instead of saying the application is closed.
test("a continuation held back by a risk challenge says so, and the challenge names what answers it", async () => {
  const app = await startApp();
  // An account with no factor of its own answers with a code by mail, so mail has to be set up.
  Object.assign(app.env, { MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@auth.test", EMAIL: { async send() { return { messageId: "m" }; } } });
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const authorize = await app.call(authorizePath(clientId));
  const signed = new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1);
  const session = adminSession(app);
  expect(await openStepUpChallenge({
    env: app.env, userId: app.adminId, sessionToken: session.session.token, reasons: ["untrusted_device"], requestPath: "/api/auth/passkey/verify-authentication",
  })).toBe(true);
  const continued = await app.call("/api/auth/oauth2/continue", { postLogin: true, oauth_query: signed });
  expect(continued.status).toBe(403);
  expect(await continued.json()).toMatchObject({ reason: "step_up_required" });
  const open = await (await app.call("/api/security/step-up/challenge")).json() as { required: boolean; ui: { methods: unknown[] } };
  expect(open.required).toBe(true);
  expect(open.ui.methods.length).toBeGreaterThan(0);
});

test("OIDC rejects claims outside the client's registered scopes at authorize and consent", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK, { scopes: ["openid"] });
  const path = authorizePath(clientId);
  const claims = { userinfo: { email: null } };
  const response = await app.call(`${path}&${new URLSearchParams({ claims: JSON.stringify(claims) })}`);
  expect(response.status).toBe(403);
  expect(await response.json()).toEqual({ error: "access_denied" });

  const authorize = await app.call(path);
  expect(authorize.status).toBe(302);
  const signed = new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1);
  const consent = await app.call("/api/auth/oauth2/consent", { accept: true, oauth_query: signed, claims });
  expect(consent.status).toBe(403);
  expect(await consent.json()).toEqual({ error: "access_denied" });
});

test("application policy bindings preserve subject case and apply without an app access policy", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const mixedCaseClientId = `Wiki-${clientId}`;
  const entityId = "https://app.example.com/SamlMetadata";
  app.sqlite.query('UPDATE "oauthClient" SET clientId = ? WHERE clientId = ?').run(mixedCaseClientId, clientId);
  app.sqlite.query("UPDATE applications SET binding = ? WHERE binding = ?").run(mixedCaseClientId, clientId);
  app.sqlite.query("INSERT INTO saml_service_providers (id, entity_id, acs_url, signing_certificate) VALUES (?, ?, ?, ?)")
    .run("saml", entityId, CALLBACK, "test-certificate");
  const policy = await app.call("/api/admin/policies", {
    name: "office-ip", type: "expression", config: { expression: 'ak_client_ip === "203.0.113.2"' },
  });
  expect(policy.status).toBe(201);
  const { policy: { id: policyId } } = await policy.json() as { policy: { id: string } };
  for (const [prefix, identifier] of [["SAML", entityId], ["OIDC", mixedCaseClientId]] as const) {
    const response = await app.call("/api/admin/policy-bindings", { target: "application", targetRef: `${prefix}:${identifier}`, policyId });
    expect(response.status).toBe(201);
    expect(await response.json()).toMatchObject({ binding: { targetRef: `${prefix.toLowerCase()}:${identifier}` } });
  }
  const session = adminSession(app);
  expect((await checkOidcAccess(app.env, mixedCaseClientId, session, { clientIp: "203.0.113.3" }))?.status).toBe(403);
  expect(await checkOidcAccess(app.env, mixedCaseClientId, session, { clientIp: "203.0.113.2" })).toBeNull();
});

test("OIDC continuation revokes a session when its bound network changes", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const authorize = await app.call(authorizePath(clientId));
  expect(authorize.status).toBe(302);
  const signed = new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1);

  app.env.SESSION_BINDING_MODE = "enforce";
  app.env.SESSION_BINDING_NETWORK = "asn";
  const session = adminSession(app);
  const request = new Request(ORIGIN);
  Object.defineProperty(request, "cf", { value: { asn: 100 } });
  expect(await bindSessionNetwork({ env: app.env, userId: app.adminId, sessionToken: session.session.token, request })).toBe(true);

  expect((await app.call("/api/auth/oauth2/continue", { postLogin: true, oauth_query: signed })).status).toBe(401);
  expect(app.sqlite.query('SELECT token FROM "session" WHERE token = ?').get(session.session.token)).toBeNull();
});

test("OIDC authorization and both continuations enforce the application's location rule", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const path = authorizePath(clientId);
  const authorize = await app.call(path);
  expect(authorize.status).toBe(302);
  const signed = new URL(authorize.headers.get("location")!, ORIGIN).search.slice(1);

  const now = new Date().toISOString();
  await saveLocationPolicy(app.env, { ...DEFAULT_LOCATION_POLICY, signal: "network" }, app.adminId);
  app.sqlite.query(`INSERT INTO location_places (id, name, latitude, longitude, radius_m, enabled, created_by, created_at, updated_at)
    VALUES ('office', 'Office', 37, 127, 500, 1, ?, ?, ?)`).run(app.adminId, now, now);
  app.sqlite.query(`INSERT INTO location_app_rules (subject, place_ids, mode) VALUES (?, '["office"]', 'enforce')`).run(`oidc:${clientId}`);

  const blocked = await app.call(path);
  expect(blocked.status).toBe(302);
  expect(blocked.headers.get("location")).toBe(`${ORIGIN}/api/auth/error?error=access_denied`);
  for (const [endpoint, action] of [["consent", { accept: true }], ["continue", { postLogin: true }]] as const) {
    const response = await app.call(`/api/auth/oauth2/${endpoint}`, { ...action, oauth_query: signed });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "access_denied", reason: "location_denied" });
  }
});

test("Device, CIBA and OAuth 1.0 decisions require the portal origin", async () => {
  const app = await startApp({
    ENABLE_DEVICE_FLOW: "true", ENABLE_CIBA: "true", ENABLE_OAUTH1: "true",
    OAUTH1_MANAGEMENT_TOKEN: "oauth1-test-management-token-0123456789",
  });
  const { clientId } = await app.makeApp("wiki", CALLBACK);
  const device = await createDeviceGrant(app.env, clientId, ["openid"]);
  const otherDevice = await createDeviceGrant(app.env, clientId, ["openid"]);
  const ciba = await createCibaRequest(app.env, { clientId, userId: app.adminId, scopes: ["openid"], bindingMessage: "" });
  const phone = await addApprovalDevice(app.env, app.adminId);
  const consumer = await createConsumer(app.env, "legacy");
  const temporary = await issueTemporaryToken(app.env, consumer.consumerKey, "oob");
  const decisions = [
    ["/api/device/flow/approve", { user_code: device.userCode }],
    ["/api/device/flow/deny", { user_code: otherDevice.userCode }],
    ["/api/ciba/decide", await phone.approve(await sha256Hex(ciba.authReqId), ciba.verificationNumber)],
    ["/api/oauth1/authorize/approve", { oauth_token: temporary.token, decision: "approve" }],
  ] as const;
  for (const [path, body] of decisions) {
    expect((await browserPost(app, path, new URLSearchParams(body))).status).toBe(403);
    expect((await browserPost(app, path, new URLSearchParams(body), "https://other.example.com")).status).toBe(403);
  }
  for (const [path, body] of decisions) {
    const response = path === "/api/oauth1/authorize/approve"
      ? await browserPost(app, path, new URLSearchParams(body), ORIGIN)
      // Approving happens on a phone (src/mfa/device-kind.ts); the other decisions do not ask.
      : await app.call(path, body, PHONE);
    expect(response.status).toBe(200);
  }
});

test("Device and CIBA persist five more seconds on each early poll", async () => {
  const app = await startApp();
  const clientId = "polling-client";
  const device = await createDeviceGrant(app.env, clientId, ["openid"]);
  const ciba = await createCibaRequest(app.env, { clientId, userId: app.adminId, scopes: ["openid"], bindingMessage: "" });
  const devicePoll = () => deviceGrantPollIntervalViolated(app.env, device.deviceCode, device.intervalSeconds);
  const cibaPoll = () => cibaPollIntervalViolated(app.env, ciba.authReqId, ciba.intervalSeconds);
  expect(await devicePoll()).toBe(false);
  expect(await cibaPoll()).toBe(false);
  for (const backoff of [5, 10]) {
    expect(await devicePoll()).toBe(true);
    expect(await cibaPoll()).toBe(true);
    expect((await loadDeviceGrantByCode(app.env, device.deviceCode))?.intervalSeconds).toBe(device.intervalSeconds + backoff);
    expect((await loadCibaRequest(app.env, ciba.authReqId))?.intervalSeconds).toBe(ciba.intervalSeconds + backoff);
  }
});

test("SWA exchange leaves the nonce available for its owner after a different user presents it", async () => {
  const app = await startApp();
  const ownerCookies = [...app.jar].map(([key, value]) => `${key}=${value}`).join("; ");
  await createSwaApplication(app.env, { id: "swa-app", name: "SWA", origin: "https://app.example.com", createdBy: app.adminId });
  expect(await setSwaApplicationEnabled(app.env, "swa-app", true)).toBe(true);
  const grant = await issueSwaGrant(app.env, { applicationId: "swa-app", userId: app.adminId, ttlSeconds: 300 });
  await createAuth(app.env).api.createUser({ body: {
    email: "second@example.com", name: "Second User", password: PASSWORD,
    role: "user", data: { username: "seconduser", emailVerified: true },
  } });
  app.jar.clear();
  expect((await app.call("/api/auth/sign-in/username", { username: "seconduser", password: PASSWORD })).status).toBe(200);
  expect((await app.call("/api/swa/exchange", { nonce: grant.nonce })).status).toBe(401);
  expect(app.sqlite.query("SELECT consumed_at FROM swa_grants WHERE nonce = ?").get(grant.nonce)).toEqual({ consumed_at: null });
  const owner = await app.call("/api/swa/exchange", { nonce: grant.nonce }, { Cookie: ownerCookies });
  expect(owner.status).toBe(200);
  expect(await owner.json()).toMatchObject({ attestation: { userId: app.adminId } });
});

test("review approval grants the full requested lifetime after a longer pending wait", async () => {
  const app = await startApp();
  const subject = "oidc:wiki";
  const rule = await createRequestRule(app.env, { name: "wiki-review", minReviewers: 1, reviewerUsers: [app.adminId] }, app.adminId);
  await createRequestBinding(app.env, { subject, ruleId: rule.id, pendingExpirySeconds: 86400 }, app.adminId);
  const requestedExpirySeconds = 3600;
  const requested = await createAccessRequest(app.env, { subject, userId: "requester", justification: "Support window", requestedExpirySeconds });
  app.sqlite.query("UPDATE access_requests SET created_at = ? WHERE id = ?")
    .run(new Date(Date.now() - 2 * requestedExpirySeconds * 1000).toISOString(), requested.id);

  const result = await reviewAccessRequest(app.env, { requestId: requested.id, reviewerId: app.adminId, decision: "approved" });
  expect(result?.newStatus).toBe("approved");
  const grant = app.sqlite.query<{ granted_at: string; expires_at: string }, [string]>(
    "SELECT granted_at, expires_at FROM app_temporal_grants WHERE request_id = ?",
  ).get(requested.id)!;
  expect(Date.parse(grant.expires_at) - Date.parse(grant.granted_at)).toBe(requestedExpirySeconds * 1000);
  expect(result?.request.grantedExpiresAt).toBe(grant.expires_at);
  expect(await hasActiveTemporalGrant(app.env, subject, "requester")).toBe(true);
});

test("access-request webhooks sign the timestamp and the exact JSON body with a derived key", async () => {
  const webhook = "https://hooks.example.com/access-requests";
  const app = await startApp({ ACCESS_REQUEST_WEBHOOK_URL: webhook });
  const send = spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 204 }));
  try {
    await notifyAccessRequestEvent(app.env, {
      type: "access_request.approved", requestId: "request", subject: "oidc:wiki", requesterId: app.adminId, justification: "Support window",
    });
    expect(send).toHaveBeenCalledTimes(1);
    const [url, init] = send.mock.calls[0]!;
    expect(String(url)).toBe(webhook);
    const body = init?.body as string;
    const timestamp = Math.floor(Date.parse(JSON.parse(body).occurredAt) / 1000);
    const derived = createHmac("sha256", app.env.AUTH_SECRET).update("workpass:webhook:access-request:v1").digest();
    const signature = createHmac("sha256", derived).update(`${timestamp}.${body}`).digest("hex");
    expect(new Headers(init?.headers).get("x-workpass-signature")).toBe(`t=${timestamp},v1=${signature}`);
  } finally {
    send.mockRestore();
  }
});
