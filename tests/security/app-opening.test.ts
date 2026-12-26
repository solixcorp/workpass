import { expect, test } from "bun:test";
import { OPENING_HEADER, recordOpeningFactor } from "../../src/access/app-opening-store";
import { workpassRedirectUri, workpassClientId } from "../../src/auth/workpass";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { base32Decode, hotpCode } from "../../src/mfa/hotp";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { createCibaRequest, decideCibaRequest, loadCibaRequest, sha256Hex } from "../../src/oauth/ciba";
import { createDeviceGrant, decideDeviceGrant, loadDeviceGrantByCode } from "../../src/oauth/device-flow";
import { createConsumer, issueTemporaryToken, loadTemporaryToken } from "../../src/oauth1/store";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";
import { generatePKCEPair } from "../oidc/oidc-crypto";
import { createTestD1 } from "../test-d1";
import { totpNow } from "./hardening-harness";
import { consumeFingerprintLookupBudget } from "../../src/security/fingerprint";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { addApprovalDevice, PHONE } from "../oauth/ciba-device";
import { attachAppOpening, openingError, sessionSatisfiesAppMfa, type AppOpening } from "../../src/access/app-opening";
import { APPROVAL_DEVICE_REQUIRED } from "../../src/mfa/app-methods";

type App = Awaited<ReturnType<typeof startApp>>;
const DOC = { Accept: "text/html", "Sec-Fetch-Mode": "navigate" };
const AJAX = { Accept: "application/json", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin" };
const CALLBACK = "https://checked.example.test/callback";
const SECRET = "JBSWY3DPEHPK3PXP";
const PHONE_AGENT = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1";
const location = (response: Response) => new URL(response.headers.get("location")!, ORIGIN);

async function authorize(clientId: string, extra: Record<string, string> = {}) {
  return `/api/auth/oauth2/authorize?${new URLSearchParams({
    client_id: clientId, redirect_uri: CALLBACK, response_type: "code", scope: "openid",
    state: "test-state", code_challenge: (await generatePKCEPair()).challenge, code_challenge_method: "S256", ...extra,
  })}`;
}

function cookie(app: App): string {
  return [...app.jar].map(([key, val]) => `${key}=${val}`).join("; ");
}

function sessionToken(app: App): string {
  const token = [...app.jar].find(([key]) => key.endsWith("session_token"))?.[1];
  return decodeURIComponent(token!).split(".")[0]!;
}

async function opening(response: Response) {
  if (response.status === 428) {
    const state = await response.json() as { openingId: string; verificationUrl: string };
    expect(state.verificationUrl).toBe(`/verify-device?opening=${state.openingId}`);
    return state.openingId;
  }
  expect(response.status).toBe(303);
  const target = location(response);
  expect(target.origin).toBe(ORIGIN);
  expect(target.pathname).toBe("/verify-device");
  expect([...target.searchParams.keys()]).toEqual(["opening"]);
  return target.searchParams.get("opening")!;
}

const endpoint = (id: string) => `/api/security/app-openings/${id}`;
const check = (app: App, id: string, fingerprintEventId?: string) => app.call(endpoint(id), { fingerprintEventId }, AJAX);
const resume = (app: App, id: string) => app.call(`${endpoint(id)}/resume`, undefined, DOC);

test("only actionable guidance leaves the opening, even with mixed or unknown findings", async () => {
  const denied = (error: string, ...reasons: string[]) => openingError(error, 403, reasons).json();
  for (const fix of ["no_signal", "needs_browser", "no_places"]) {
    expect(await denied("location_denied", fix)).toEqual({ state: "denied", error: "location_denied", fix });
  }
  for (const fix of ["device_not_managed", "disk_not_encrypted", "edr_unhealthy", "os_family_not_allowed", "missing_or_expired_report"]) {
    expect(await denied("device_posture_denied", fix)).toEqual({ state: "denied", error: "device_posture_denied", fix });
  }
  expect(await denied("device_posture_denied", "missing_or_expired_report", "device_not_managed")).toEqual({
    state: "denied", error: "device_posture_denied", fix: "device_not_managed",
  });
  expect(await denied("device_posture_denied", "risk_score_too_high")).toEqual({ state: "denied", error: "device_posture_denied" });
  expect(await denied("location_denied", "outside")).toEqual({ state: "denied", error: "location_denied" });
  for (const reason of ["missing_event", "invalid_event", "replayed_event", "open_id_missing", "open_id_invalid", "geo_position_unavailable",
    "low_identification_confidence", "provider_unavailable", "lookup_rate_limited"]) {
    expect(await denied("device_risk_denied", reason)).toEqual({ state: "denied", error: "device_risk_denied", fix: "unchecked" });
    expect(await denied("device_risk_denied", reason, "vpn_detected")).toEqual({ state: "denied", error: "device_risk_denied" });
  }
  for (const signals of [[], ["developer_tools_detected"], ["proxy_detected"], ["impossible_travel"], ["unknown", "invalid_event"]]) {
    expect(await denied("device_risk_denied", ...signals)).toEqual({ state: "denied", error: "device_risk_denied" });
  }
});

function requireAge(app: App, clientId: string, age: number | null, method = "hotp") {
  app.sqlite.query(`INSERT INTO app_access_policies (subject, require_mfa, mfa_methods, mfa_max_age_seconds, updated_by, updated_at)
    VALUES (?, 1, ?, ?, 'test', 'test') ON CONFLICT(subject) DO UPDATE SET mfa_max_age_seconds = excluded.mfa_max_age_seconds`)
    .run(`oidc:${clientId}`, method, age);
}

async function registerHotp(app: App) {
  app.sqlite.query("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('opening', ?, 'Token', ?, 1, 'test')")
    .run(app.adminId, SECRET);
  expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "hotp")).toBe(true);
}

const verifyHotp = async (app: App, id: string, counter: number) => app.call("/api/mfa/hotp/verify",
  { code: await hotpCode(base32Decode(SECRET), counter) }, { ...AJAX, [OPENING_HEADER]: id });

test("app MFA proof selection is consistent across protocol subjects and freshness rules", async () => {
  const { env, sqlite } = await startApp();
  const session = { user: { id: "user" }, session: { token: "asking-session" } };
  const doors = ["app:example", "oidc:client", "saml:sp", "wsfed:realm", "swa:site", "gateway:proxy"];
  const cases = [
    { methods: [], passes: ["push", "totp", "sms", "unknown"] },
    { methods: ["push"], passes: ["push"] },
    { methods: ["totp"], passes: ["totp"] },
    { methods: ["push", "sms"], passes: ["push", "sms"] },
  ];
  try {
    for (const method of ["push", "totp", "sms", "unknown", null]) {
      sqlite.run("DELETE FROM session_mfa_proofs");
      sqlite.run("DELETE FROM session_mfa_method_proofs");
      if (method) expect(await recordSessionMfaProof(env, session.session.token, session.user.id, method)).toBe(true);
      for (const subject of doors) {
        for (const { methods, passes } of cases) {
          const allowed = method !== null && passes.includes(method);
          const policy = { requireMfa: true, mfaMethods: methods };
          const request = new Request(ORIGIN);
          attachAppOpening(request, { subject, user_id: session.user.id, session_token: session.session.token, verified_method: method } as AppOpening);
          for (const age of [null, 0, 120]) {
            const rule = { ...policy, mfaMaxAgeSeconds: age };
            if (age === 0) expect(await sessionSatisfiesAppMfa(env, session, subject, rule)).toBe(false);
            expect(await sessionSatisfiesAppMfa(env, session, subject, rule, request)).toBe(allowed);
          }
        }
      }
    }
    // Legacy approvals in the aggregate column are indistinguishable from authenticator proofs.
    sqlite.run("INSERT INTO session_mfa_proofs VALUES (?, ?, ?, 'totp')", [session.session.token, session.user.id, new Date().toISOString()]);
    expect(await sessionSatisfiesAppMfa(env, session, doors[0]!, { requireMfa: true, mfaMethods: ["totp"] })).toBe(true);
    expect(await sessionSatisfiesAppMfa(env, session, doors[0]!, { requireMfa: true, mfaMethods: ["push"] })).toBe(false);
    sqlite.run("INSERT INTO session_mfa_method_proofs VALUES (?, ?, 'push', ?)", [session.session.token, session.user.id, Date.now() - 121_000]);
    expect(await sessionSatisfiesAppMfa(env, session, doors[0]!, { requireMfa: true, mfaMethods: ["push"], mfaMaxAgeSeconds: 120 })).toBe(false);
  } finally {
    sqlite.close();
  }
});

test("phone approval policy is stored and offered only with an eligible device", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("phone-policy", CALLBACK);
  const subject = `oidc:${clientId}`;
  const policies = "/api/admin/app-access-policies";
  const stepUp = `/api/security/step-up/challenge?${new URLSearchParams({ subject })}`;
  const save = (mfaMethods: string[], mfaMaxAgeSeconds: number | null) =>
    app.call(policies, { subject, requireMfa: true, mfaMethods, mfaMaxAgeSeconds }, {}, "PUT");
  try {
    expect((await save(["push", "push"], null)).status).toBe(200);
    const listed = await (await app.call(policies)).json() as { availableMfaMethods: object[]; policies: object[] };
    expect(listed.availableMfaMethods).toContainEqual({ id: "push", label: "휴대폰 승인", enabledGlobally: true });
    expect(listed.policies).toContainEqual(expect.objectContaining({ subject, mfaMethods: ["push"] }));
    const assignment = await app.call("/api/admin/applications/phone-policy/assignment", { mode: "everyone", mfaMaxAgeSeconds: 120 }, {}, "PUT");
    expect(assignment.status).toBe(200);
    expect(await (await app.call("/api/admin/applications/phone-policy/assignment")).json()).toMatchObject({ mfaMethods: ["push"], mfaMaxAgeSeconds: 120 });
    const device = await addApprovalDevice(app.env, app.adminId);
    app.sqlite.run("UPDATE mfa_push_devices SET device_kind = 'computer' WHERE id = ?", [device.id]);
    expect(await (await app.call(stepUp)).json()).toMatchObject({ reason: APPROVAL_DEVICE_REQUIRED.code, error: APPROVAL_DEVICE_REQUIRED.message });
    const absent = await opening(await app.call(await authorize(clientId), undefined, DOC));
    expect(await (await check(app, absent)).json()).toEqual({ state: "denied", error: APPROVAL_DEVICE_REQUIRED.code, message: APPROVAL_DEVICE_REQUIRED.message });

    const gateway = "/api/admin/access-gateway-apps";
    const gatewayPolicy = { slug: "phone-policy", name: "Gateway phone policy", upstream_origin: "https://gateway.example.test", secret: "a".repeat(32), require_mfa: true, mfaMethods: ["push"], mfaMaxAgeSeconds: 120 };
    expect((await app.call(gateway, gatewayPolicy)).status).toBe(201);
    expect((await app.call(`${gateway}/phone-policy/enable`, {})).status).toBe(200);
    expect(await (await app.call(gateway)).json()).toMatchObject({ apps: [{ slug: "phone-policy", mfaMethods: ["push"], mfaMaxAgeSeconds: 120 }] });
    const proxy = "/api/gateway/proxy/phone-policy/page";
    const gatewayAbsent = await opening(await app.call(proxy, undefined, DOC));
    expect(await (await check(app, gatewayAbsent)).json()).toMatchObject({ error: APPROVAL_DEVICE_REQUIRED.code });
    app.sqlite.run("UPDATE mfa_push_devices SET device_kind = 'tablet' WHERE id = ?", [device.id]);
    for (const age of [null, 0, 120]) {
      expect((await save(["push"], age)).status).toBe(200);
      expect(await (await app.call(stepUp)).json()).toMatchObject({ methods: ["push"], ui: { push: true, methods: [{ key: "workpass_push" }] } });
      const id = await opening(await app.call(await authorize(clientId), undefined, DOC));
      expect(await (await check(app, id)).json()).toMatchObject({ methods: ["push"], bindFactor: age === 0 });
      if (age === 0) expect(app.sqlite.query("SELECT offered_methods FROM app_openings WHERE id = ?").get(id)).toEqual({ offered_methods: "push" });
      expect((await app.call(`${gateway}/phone-policy`, { ...gatewayPolicy, mfaMaxAgeSeconds: age }, {}, "PUT")).status).toBe(200);
      const proxyOpening = await opening(await app.call(proxy, undefined, DOC));
      expect(await (await check(app, proxyOpening)).json()).toMatchObject({ methods: ["push"], bindFactor: age === 0 });
    }
    expect((await save(["totp"], null)).status).toBe(200);
    expect(await (await app.call(stepUp)).json()).toMatchObject({ requiredMethods: ["totp"] });
  } finally {
    app.sqlite.close();
  }
});

test("push answers the bound opening from a separate phone session and records only push", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("push-answer", CALLBACK);
  const requester = { cookie: cookie(app), token: sessionToken(app) };
  const subject = `oidc:${clientId}`;
  const path = await authorize(clientId);
  requireAge(app, clientId, 0, "push");
  const device = await addApprovalDevice(app.env, app.adminId);
  app.sqlite.run("UPDATE mfa_push_devices SET device_kind = 'phone' WHERE id = ?", [device.id]);
  try {
    const openingId = await opening(await app.call(path, undefined, DOC));
    const screen = await (await check(app, openingId)).json();
    expect(screen).toMatchObject({ state: "mfa_required", bindFactor: true, methods: ["push"] });
    expect(screen).not.toHaveProperty("session");
    expect(screen).not.toHaveProperty("reasons");
    const create = "/api/mfa/push/challenges";
    const headers = { ...AJAX, [OPENING_HEADER]: openingId };
    const local = await app.call(create, { here: [device.id] }, headers);
    expect(local.status).toBe(409);
    expect(await local.json()).toMatchObject({ reason: "same_approval_device" });
    const started = await app.call(create, {}, headers);
    expect(started.status).toBe(201);
    const challenge = await started.json() as { challengeId: string; number: number };
    const stored = app.sqlite.query("SELECT options_json, challenge_nonce FROM mfa_push_challenges WHERE id = ?").get(challenge.challengeId) as { options_json: string; challenge_nonce: string };
    expect(new Set(JSON.parse(stored.options_json)).size).toBe(3);
    const payload = {
      deviceId: device.id, action: "approve", selectedNumber: challenge.number,
      signature: await device.sign(`workpass:push:v1:${challenge.challengeId}:approve:${challenge.number}:${stored.challenge_nonce}`),
    };
    const answer = `${create}/${challenge.challengeId}/respond`;
    expect((await app.call(answer, payload, { "User-Agent": PHONE_AGENT })).status).toBe(403);
    app.jar.clear();
    expect((await app.call("/api/auth/sign-in/username", { username: "handoff", password: PASSWORD }, { "User-Agent": PHONE_AGENT })).status).toBe(200);
    expect(await (await app.call(answer, payload, { "User-Agent": PHONE_AGENT })).json()).toEqual({ status: "approved" });
    expect((await app.call(answer, payload, { "User-Agent": PHONE_AGENT })).status).toBe(409);
    expect(app.sqlite.query("SELECT verified_method FROM app_openings WHERE id = ?").get(openingId)).toEqual({ verified_method: "push" });
    expect(app.sqlite.query("SELECT methods FROM session_mfa_proofs WHERE session_token = ?").get(requester.token)).toEqual({ methods: "push" });
    expect(await (await app.call(endpoint(openingId), undefined, { Cookie: requester.cookie })).json()).toMatchObject({ state: "ready" });
    app.sqlite.run("UPDATE app_access_policies SET mfa_methods = 'totp' WHERE subject = ?", [subject]);
    expect(await (await app.call(endpoint(openingId), undefined, { Cookie: requester.cookie })).json()).toMatchObject({ error: "opening_policy_changed" });
  } finally {
    app.sqlite.close();
  }
});

test("an OIDC opening can be checked and resumed only once by its own session", async () => {
  const app = await startApp();
  const first = (await app.makeApp("first", CALLBACK)).clientId;
  const second = (await app.makeApp("second", CALLBACK)).clientId;
  const firstPath = await authorize(first);
  const id = await opening(await app.call(firstPath, undefined, DOC));
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "device_required", fingerprint: false, app: { name: "first" } });
  expect((await resume(app, id)).status).toBe(409);
  expect((await app.call(`${endpoint(id)}/resume?next=https://evil.test`, undefined, { ...DOC, Cookie: "missing=1" })).status).toBe(401);
  const initialCookie = cookie(app);
  app.jar.clear();
  expect((await app.call("/api/auth/sign-in/username", { username: "handoff", password: PASSWORD })).status).toBe(200);
  expect((await app.call(endpoint(id))).status).toBe(410);
  expect((await app.call(`${endpoint(id)}/resume`, undefined, DOC)).status).toBe(410);
  const headers = { ...DOC, Cookie: initialCookie };
  expect(await (await app.call(endpoint(id), {}, { ...AJAX, Cookie: initialCookie })).json()).toMatchObject({ state: "ready" });

  // A query value in another authorization request cannot act as a continuation.
  const swapped = await app.call(`${await authorize(second)}&opening=${id}&fingerprint_event_id=fake`, undefined, headers);
  const expired = await opening(swapped);
  expect(expired).not.toBe(id);
  app.sqlite.query("UPDATE app_openings SET expires_at = ? WHERE id = ?").run(Date.now() - 1, expired);
  expect((await app.call(endpoint(expired), undefined, headers)).status).toBe(410);
  const results = await Promise.all([app.call(`${endpoint(id)}/resume?next=https://evil.test`, undefined, headers), app.call(`${endpoint(id)}/resume`, undefined, headers)]);
  expect(results.map((response) => response.status).sort()).toEqual([302, 410]);
  const accepted = results.find((response) => response.status === 302)!;
  expect(location(accepted).origin).not.toBe("https://evil.test");
  expect((await app.call(`${endpoint(id)}/resume`, undefined, headers)).status).toBe(410);
  app.sqlite.close();
});

test("the additive migration upgrades an existing app openings table in place", async () => {
  const { db, sqlite } = createTestD1();
  sqlite.exec(`CREATE TABLE app_openings (
    id TEXT PRIMARY KEY, session_token TEXT NOT NULL, user_id TEXT NOT NULL, subject TEXT NOT NULL,
    destination TEXT NOT NULL, method TEXT NOT NULL, content_type TEXT, body TEXT, delivery TEXT NOT NULL,
    state TEXT NOT NULL, reasons TEXT NOT NULL, verified_method TEXT, expires_at INTEGER NOT NULL
  )`);
  sqlite.exec(`INSERT INTO app_openings VALUES ('legacy', 'token', 'user', 'oidc:app', '/api/auth/oauth2/authorize',
    'GET', NULL, NULL, 'oauth', 'pending', '[]', NULL, 1)`);
  const env = { DB: db } as Env;
  await ensureApplicationTables(env);
  await ensureApplicationTables(env);
  expect(sqlite.query("SELECT id, body_sealed, offered_methods, factor_use, factor_use_until FROM app_openings").get()).toEqual({
    id: "legacy", body_sealed: 0, offered_methods: "", factor_use: null, factor_use_until: null,
  });
  expect(sqlite.query("SELECT name FROM sqlite_master WHERE name = 'app_openings_factor_use_idx'").get()).not.toBeNull();
  expect(sqlite.query("SELECT name FROM sqlite_master WHERE name = 'app_opening_totp_uses'").get()).not.toBeNull();
  sqlite.close();
});

test("OIDC signs its consent continuation, carries one opening-specific factor, and refuses replay without a new opening", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("consent", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 0);
  const path = await authorize(clientId, { prompt: "consent" });
  const ids = await Promise.all([app.call(path, undefined, DOC), app.call(path, undefined, DOC)].map(async (response) => opening(await response)));
  for (const id of ids) expect(await (await check(app, id)).json()).toMatchObject({ state: "mfa_required", bindFactor: true, methods: ["hotp"] });

  const answered = await Promise.all(ids.map((id) => verifyHotp(app, id, 0)));
  expect(answered.filter((response) => response.ok)).toHaveLength(1);
  const winner = ids[answered.findIndex((response) => response.ok)]!;
  const waiting = ids.find((id) => id !== winner)!;
  expect((await resume(app, waiting)).status).toBe(409);
  const continued = await resume(app, winner);
  expect(continued.status).toBe(302);
  expect(location(continued).pathname).toBe("/consent");
  const oauthQuery = location(continued).searchParams.toString();
  const consent = { oauth_query: oauthQuery, accept: true, scope: "openid" };
  const signed = await app.call("/api/auth/oauth2/consent", consent, AJAX);
  expect(signed.status).toBe(200);
  const result = (await signed.json()) as { url?: string; redirectURI?: string };
  expect(new URL(result.url ?? result.redirectURI!).searchParams.has("code")).toBe(true);
  expect((await app.call("/api/auth/oauth2/consent", consent, AJAX)).status).toBe(428);
  expect((await resume(app, winner)).status).toBe(410);
  expect((await verifyHotp(app, waiting, 1)).status).toBe(200);
  expect((await resume(app, waiting)).status).toBe(302);
  app.sqlite.close();
});

test("freshness uses the timestamp of the accepted factor, and null keeps the legacy proof semantics", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("freshness", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 60);
  const path = await authorize(clientId);
  let id = await opening(await app.call(path, undefined, DOC));
  expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
  const expired = Date.now() - 61_000;
  app.sqlite.query("UPDATE session_mfa_method_proofs SET verified_at = ? WHERE method = 'hotp'").run(expired);
  expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "totp")).toBe(true);
  expect((await resume(app, id)).status).toBe(409);
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "mfa_required", bindFactor: false, methods: ["hotp"] });
  requireAge(app, clientId, null);
  id = await opening(await app.call(path, undefined, DOC));
  expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
  expect((await resume(app, id)).status).toBe(302);
  app.sqlite.close();
});

test("one submitted TOTP can mark only one opening even if concurrent verifiers report success", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("two-tabs", CALLBACK);
  const path = await authorize(clientId);
  const ids = await Promise.all([app.call(path, undefined, DOC), app.call(path, undefined, DOC)].map(async (response) => opening(await response)));
  for (const id of ids) {
    await check(app, id);
    app.sqlite.query("UPDATE app_openings SET offered_methods = 'totp' WHERE id = ?").run(id);
  }
  const results = await Promise.all(ids.map((id) => recordOpeningFactor(app.env,
    new Request(`${ORIGIN}/api/auth/two-factor/verify-totp`, { headers: { Origin: ORIGIN, [OPENING_HEADER]: id } }),
    sessionToken(app), app.adminId, "totp", { code: "123456" })));
  expect(results.filter(Boolean)).toHaveLength(1);
  app.sqlite.close();
});

test("admin MFA reset clears timed MFA and opening-specific evidence for that account", async () => {
  const app = await startApp();
  const timed = (await app.makeApp("reset-timed", CALLBACK)).clientId;
  const every = (await app.makeApp("reset-every", CALLBACK)).clientId;
  await registerHotp(app);
  requireAge(app, timed, 60);
  requireAge(app, every, 0);
  const oldTimed = await opening(await app.call(await authorize(timed), undefined, DOC));
  const oldEvery = await opening(await app.call(await authorize(every), undefined, DOC));
  expect(await (await check(app, oldTimed)).json()).toMatchObject({ state: "ready" });
  expect(await (await check(app, oldEvery)).json()).toMatchObject({ state: "mfa_required" });
  expect((await verifyHotp(app, oldEvery, 0)).status).toBe(200);
  expect(await (await app.call(endpoint(oldEvery))).json()).toMatchObject({ state: "ready" });

  const device = await createDeviceGrant(app.env, every, ["openid"]);
  const ciba = await createCibaRequest(app.env, { clientId: every, userId: app.adminId, scopes: ["openid"], bindingMessage: "MFA reset" });
  const cibaHash = await sha256Hex(ciba.authReqId);
  const session = app.sqlite.query('SELECT id FROM "session" WHERE token = ?').get(sessionToken(app)) as { id: string };
  expect(await decideDeviceGrant(app.env, device.userCode, true, app.adminId, session.id, "hotp")).toBe(true);
  const phone = await addApprovalDevice(app.env, app.adminId);
  expect(await decideCibaRequest(app.env, cibaHash, app.adminId, { number: ciba.verificationNumber, deviceId: phone.id, sessionToken: sessionToken(app), answering: "phone" }, session.id, "hotp")).toBe("approved");

  expect((await app.call(`/api/admin/users/${app.adminId}/mfa/reset`, {})).status).toBe(200);
  expect(app.sqlite.query("SELECT method FROM session_mfa_method_proofs WHERE user_id = ?").all(app.adminId)).toEqual([]);
  expect(app.sqlite.query("SELECT verified_method FROM app_openings WHERE id = ?").get(oldEvery)).toEqual({ verified_method: null });
  const approvals = [await loadDeviceGrantByCode(app.env, device.deviceCode), await loadCibaRequest(app.env, ciba.authReqId)];
  for (const approval of approvals) {
    expect(approval?.status).toBe("approved");
    expect(approval?.approvalMfaMethod).toBeUndefined();
  }
  for (const id of [oldTimed, oldEvery]) {
    const response = await resume(app, id);
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ error: "mfa_unavailable" });
  }
  app.sqlite.close();
});

test("confirming a new HOTP token does not verify the current app opening", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("new-hotp", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 0);
  const id = await opening(await app.call(await authorize(clientId), undefined, DOC));
  expect(await (await check(app, id)).json()).toMatchObject({ state: "mfa_required", methods: ["hotp"] });
  await grantEnrollGate(app.env.DB);
  const enrollment = await app.call("/api/mfa/hotp/enroll", { label: "Second token" });
  expect(enrollment.status).toBe(201);
  const { tokenId, secretBase32 } = await enrollment.json() as { tokenId: string; secretBase32: string };
  const verify = (code: string) => app.call("/api/mfa/hotp/verify", { tokenId, code }, { ...AJAX, [OPENING_HEADER]: id });
  expect((await verify(await hotpCode(base32Decode(secretBase32), 0))).status).toBe(200);
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "mfa_required", bindFactor: true });
  expect((await verify(await hotpCode(base32Decode(secretBase32), 1))).status).toBe(200);
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "ready" });
  app.sqlite.close();
});

async function enrollAuthenticator(app: App) {
  await grantEnrollGate(app.env.DB);
  const enabled = await app.call("/api/auth/two-factor/enable", { method: "totp", password: PASSWORD });
  expect(enabled.status).toBe(200);
  const { totpURI } = await enabled.json() as { totpURI: string };
  return new URL(totpURI).searchParams.get("secret")!;
}

test("Better Auth enrollment confirmation rotates the session without satisfying an opening", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("new-totp", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 0, "totp,hotp");
  const id = await opening(await app.call(await authorize(clientId), undefined, DOC));
  await check(app, id);
  // Model an opening that offered a prior authenticator before the user replaced it.
  app.sqlite.query("UPDATE app_openings SET offered_methods = 'totp' WHERE id = ?").run(id);
  const secret = await enrollAuthenticator(app);
  const before = sessionToken(app);
  const confirmed = await app.call("/api/auth/two-factor/verify-totp", { code: await totpNow(secret) }, { ...AJAX, [OPENING_HEADER]: id });
  expect(confirmed.status).toBe(200);
  expect(sessionToken(app)).not.toBe(before);
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "mfa_required", bindFactor: true });
  app.sqlite.close();
});

test("a TOTP accepted without an app opening cannot satisfy an every-opening policy", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("totp-reuse", CALLBACK);
  const secret = await enrollAuthenticator(app);
  // Start with an already enrolled factor to exercise normal verification, independent of enrollment.
  app.sqlite.query('UPDATE "twoFactor" SET verified = 1 WHERE userId = ?').run(app.adminId);
  app.sqlite.query('UPDATE "user" SET twoFactorEnabled = 1 WHERE id = ?').run(app.adminId);
  const code = await totpNow(secret);
  const factor = "/api/auth/two-factor/verify-totp";
  expect((await app.call(factor, { code })).status).toBe(200);
  requireAge(app, clientId, 0, "totp");
  const id = await opening(await app.call(await authorize(clientId), undefined, DOC));
  expect(await (await check(app, id)).json()).toMatchObject({ state: "mfa_required", bindFactor: true });
  expect((await app.call(factor, { code }, { ...AJAX, [OPENING_HEADER]: id })).status).toBe(409);
  expect(await (await app.call(endpoint(id))).json()).toMatchObject({ state: "mfa_required" });
  app.sqlite.close();
});

test("Fingerprint enforcement, passive OIDC, and WorkPass's client use the appropriate entry points", async () => {
  const app = await startApp();
  const client = (await app.makeApp("risk-switch", CALLBACK)).clientId;
  app.sqlite.query('UPDATE oauthClient SET skipConsent = 1 WHERE clientId = ?').run(client);
  const passive = await authorize(client, { prompt: "none" });
  expect(location(await app.call(passive, undefined, DOC)).searchParams.has("code")).toBe(true);
  app.env.FINGERPRINT_SERVER_API_KEY = "test";
  app.env.FINGERPRINT_PUBLIC_API_KEY = "test";
  const passiveCount = app.sqlite.query("SELECT COUNT(*) AS n FROM app_openings").get();
  app.env.FINGERPRINT_BLOCK_SIGN_IN = "true";
  const refused = location(await app.call(passive, undefined, DOC));
  expect([refused.origin, refused.searchParams.get("error")]).toEqual([new URL(CALLBACK).origin, "interaction_required"]);
  expect(app.sqlite.query("SELECT COUNT(*) AS n FROM app_openings").get()).toEqual(passiveCount);

  const id = await opening(await app.call(await authorize(client), undefined, DOC));
  const denied = await check(app, id);
  expect(denied.status).toBe(403);
  const result = { state: "denied", error: "device_risk_denied", fix: "unchecked" };
  expect(await denied.json()).toEqual(result);
  expect(await (await app.call(endpoint(id))).json()).toEqual(result);
  expect(app.sqlite.query("SELECT reasons FROM app_openings WHERE id = ?").get(id)).toEqual({
    reasons: JSON.stringify(["device_risk_denied", "missing_event"]),
  });
  const detections = ["developer_tools_detected", "vpn_detected", "high_activity_device_detected", "rapid_network_change"];
  app.sqlite.query("UPDATE app_openings SET reasons = ? WHERE id = ?").run(JSON.stringify(["device_risk_denied", ...detections, "missing_event"]), id);
  expect(await (await app.call(endpoint(id))).json()).toEqual({ state: "denied", error: "device_risk_denied" });
  const direct = await app.call(await authorize(client), undefined, { "X-WorkPass-App-Opening": id });
  expect(direct.status).toBe(428);
  expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "totp")).toBe(true);
  expect(location(await app.call(passive, undefined, DOC)).searchParams.has("code")).toBe(true);
  const answered = await opening(await app.call(await authorize(client), undefined, DOC));
  expect(await (await check(app, answered, "invalid event")).json()).toMatchObject({ state: "ready" });
  const portalId = await workpassClientId(app.env);
  const portal = await authorize(portalId, { redirect_uri: workpassRedirectUri(app.env) });
  requireAge(app, portalId, 0, "totp");
  const checkedPortal = await opening(await app.call(portal, undefined, DOC));
  expect(await (await check(app, checkedPortal)).json()).toMatchObject({ state: "ready" });
  expect(location(await resume(app, checkedPortal)).searchParams.has("code")).toBe(true);
  const expiredProof = Date.now() - 86_400_001;
  app.sqlite.query("UPDATE session_mfa_method_proofs SET verified_at = ? WHERE session_token = ?").run(expiredProof, sessionToken(app));
  expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "hotp")).toBe(true);
  expect(location(await app.call(passive, undefined, DOC)).searchParams.get("error")).toBe("interaction_required");
  const portalOpening = await opening(await app.call(portal, undefined, DOC));
  expect(await (await check(app, portalOpening)).json()).toMatchObject({ error: "device_risk_denied" });
  app.env.FINGERPRINT_BLOCK_SIGN_IN = "false";
  expect(await (await check(app, await opening(await app.call(await authorize(client), undefined, DOC)))).json()).toMatchObject({ state: "ready" });
  expect(location(await app.call(portal, undefined, DOC)).pathname).not.toBe("/verify-device");
  app.sqlite.close();
});

test("the Fingerprint opening budget is separate from sign-in and exhaustion leaves a retryable opening", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("lookup-budget", CALLBACK);
  app.env.FINGERPRINT_SERVER_API_KEY = "test";
  const path = await authorize(clientId);
  const request = new Request(ORIGIN);
  expect(await consumeFingerprintLookupBudget({ env: app.env, request, limit: 20 })).toBe(true);
  app.sqlite.query("UPDATE fingerprint_lookup_limits SET request_count = 20").run();
  expect(await consumeFingerprintLookupBudget({ env: app.env, request, limit: 20 })).toBe(false);
  const id = await opening(await app.call(path, undefined, DOC));
  expect(await (await check(app, id, "invalid event")).json()).toMatchObject({ state: "ready" });

  const key = `app_opening_fingerprint:${app.adminId}`;
  app.sqlite.query("UPDATE fingerprint_lookup_limits SET request_count = 20 WHERE budget_key = ?").run(key);
  const pending = await opening(await app.call(path, undefined, DOC));
  const limited = await check(app, pending, "invalid event");
  expect(limited.status).toBe(429);
  expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
  expect(await limited.json()).toMatchObject({ state: "device_required", error: "device_check_rate_limited" });
  expect(await (await app.call(endpoint(pending))).json()).toMatchObject({ state: "device_required" });
  app.sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key = ?").run(key);
  expect(await (await check(app, pending, "invalid event")).json()).toMatchObject({ state: "ready" });
  app.sqlite.close();
});

test("at opening capacity, a new navigation evicts the oldest pending opening and preserves checked ones", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("opening-capacity", CALLBACK);
  const path = await authorize(clientId);
  const checked = await opening(await app.call(path, undefined, DOC));
  expect(await (await check(app, checked)).json()).toMatchObject({ state: "ready" });
  const oldest = await opening(await app.call(path, undefined, DOC));
  app.sqlite.query(`WITH RECURSIVE slots(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM slots WHERE n < 30)
    INSERT INTO app_openings (id, session_token, user_id, subject, destination, method, delivery, expires_at)
    SELECT 'fixture-' || n, session_token, user_id, subject, destination, method, delivery, expires_at + 1
    FROM slots, app_openings WHERE id = ?`).run(oldest);
  const newest = await opening(await app.call(path, undefined, DOC));
  expect((await app.call(endpoint(oldest))).status).toBe(410);
  expect(await (await app.call(endpoint(checked))).json()).toMatchObject({ state: "ready" });
  expect(await (await app.call(endpoint(newest))).json()).toMatchObject({ state: "device_required" });
  app.sqlite.close();
});

test("OAuth 1.0a approval retains the original form and consumes its temporary token only after verification", async () => {
  const app = await startApp({ ENABLE_OAUTH1: "true", OAUTH1_MANAGEMENT_TOKEN: "oauth1-test-management-0123456789abcdef" });
  const consumer = await createConsumer(app.env, "Checked OAuth1");
  const pending = await issueTemporaryToken(app.env, consumer.consumerKey, CALLBACK);
  const path = "/api/oauth1/authorize/approve";
  const form = new URLSearchParams({ oauth_token: pending.token, decision: "approve" }).toString();
  const id = await opening(await app.call(path, form, { ...DOC, "Content-Type": "application/x-www-form-urlencoded" }));
  expect((await loadTemporaryToken(app.env, pending.token))?.approved).toBe(false);
  expect((await resume(app, id)).status).toBe(409);
  expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
  const continued = await resume(app, id);
  expect(continued.status).toBe(302);
  const accepted = location(continued);
  expect(accepted.searchParams.get("oauth_verifier")).toBe(pending.verifier);
  expect((await resume(app, id)).status).toBe(410);
  app.sqlite.close();
});

test("browser device and CIBA approvals carry their own MFA proof; pending requests cannot use an older session proof", async () => {
  const app = await startApp({ ENABLE_DEVICE_FLOW: "true", ENABLE_CIBA: "true" });
  const { clientId } = await app.makeApp("device-approvals", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 0);
  const device = await createDeviceGrant(app.env, clientId, ["openid"]);
  const ciba = await createCibaRequest(app.env, { clientId, userId: app.adminId, scopes: ["openid"], bindingMessage: "" });
  const phone = await addApprovalDevice(app.env, app.adminId);
  const flows = [
    { path: "/api/device/flow/approve", body: { user_code: device.userCode }, load: () => loadDeviceGrantByCode(app.env, device.deviceCode) },
    // The signature travels in the held body and is checked again when it is replayed.
    { path: "/api/ciba/decide", body: await phone.approve(await sha256Hex(ciba.authReqId), ciba.verificationNumber), load: () => loadCibaRequest(app.env, ciba.authReqId) },
  ];
  let counter = 0;
  for (const flow of flows) {
    // Approving happens on a phone (src/mfa/device-kind.ts); the page is the same for the other flows.
    expect((await app.call(flow.path, flow.body, PHONE)).status).toBe(403);
    const id = await opening(await app.call(flow.path, flow.body, { ...AJAX, ...PHONE }));
    expect((await flow.load())?.status).toBe("pending");
    expect(await (await check(app, id)).json()).toMatchObject({ state: "mfa_required", bindFactor: true });
    expect((await verifyHotp(app, id, counter++)).status).toBe(200);
    const done = await app.call(`${endpoint(id)}/resume`, {}, { ...AJAX, ...PHONE });
    expect(done.status).toBe(200);
    expect(await done.json()).toEqual({ status: "approved" });
    const factors = flow.path === "/api/ciba/decide"
      ? { approvalMfaMethod: "push", openingMfaMethod: "hotp" }
      : { approvalMfaMethod: "hotp" };
    expect(await flow.load()).toMatchObject({ status: "approved", ...factors });
    expect((await app.call(`${endpoint(id)}/resume`, {}, AJAX)).status).toBe(410);
  }
  app.sqlite.close();
});

test("a CIBA approval held for the device check needs its approval device still when it is resumed", async () => {
  const app = await startApp({ ENABLE_CIBA: "true" });
  const { clientId } = await app.makeApp("ciba-resume", CALLBACK);
  await registerHotp(app);
  requireAge(app, clientId, 0);
  const phone = await addApprovalDevice(app.env, app.adminId);
  const ciba = await createCibaRequest(app.env, { clientId, userId: app.adminId, scopes: ["openid"], bindingMessage: "" });
  const id = await sha256Hex(ciba.authReqId);
  // Without the device's signature there is not even a device check to pass.
  const unsigned = await app.call("/api/ciba/decide", { request: id, decision: "approve", number: ciba.verificationNumber }, AJAX);
  expect(unsigned.status).toBe(403);
  expect(await unsigned.json()).toMatchObject({ reason: "approval_device_required" });
  expect(app.sqlite.query("SELECT COUNT(*) AS n FROM app_openings").get()).toEqual({ n: 0 });
  const held = await opening(await app.call("/api/ciba/decide", await phone.approve(id, ciba.verificationNumber), { ...AJAX, ...PHONE }));
  expect(await (await check(app, held)).json()).toMatchObject({ state: "mfa_required" });
  expect((await verifyHotp(app, held, 0)).status).toBe(200);
  // Removed in the meantime: the replayed approval approves nothing, and the request stays open to be turned down.
  await phone.revoke();
  const done = await app.call(`${endpoint(held)}/resume`, {}, { ...AJAX, ...PHONE });
  expect(done.status).toBe(403);
  expect(await done.json()).toMatchObject({ reason: "approval_device_required" });
  expect((await loadCibaRequest(app.env, ciba.authReqId))?.status).toBe("pending");
  expect(await (await app.call("/api/ciba/decide", { request: id, decision: "deny" }, AJAX)).json()).toEqual({ status: "denied" });
  app.sqlite.close();
});

test("a signed CIBA answer satisfies a push policy and never substitutes for TOTP", async () => {
  const app = await startApp({ ENABLE_CIBA: "true" });
  const { clientId, clientSecret } = await app.makeApp("ciba-push", CALLBACK, { grants: ["authorization_code", "ciba"] });
  const phone = await addApprovalDevice(app.env, app.adminId);
  app.sqlite.run("UPDATE mfa_push_devices SET device_kind = 'phone' WHERE id = ?", [phone.id]);
  const browser = { ...AJAX, "User-Agent": PHONE_AGENT };
  const subject = `oidc:${clientId}`;
  try {
    for (const age of [null, 0, 120]) {
      for (const method of ["push", "totp"]) {
        app.sqlite.run("DELETE FROM app_access_policies WHERE subject = ?", [subject]);
        requireAge(app, clientId, age, method);
        const request = await createCibaRequest(app.env, { clientId, userId: app.adminId, scopes: ["openid"], bindingMessage: "" });
        const body = await phone.approve(await sha256Hex(request.authReqId), request.verificationNumber);
        const held = await opening(await app.call("/api/ciba/decide", body, browser));
        const feedback = await (await app.call(endpoint(held), {}, browser)).json();
        if (method === "totp") {
          expect(feedback).toMatchObject({ state: "denied", error: "mfa_unavailable" });
          expect(await loadCibaRequest(app.env, request.authReqId)).toMatchObject({ status: "pending" });
          continue;
        }
        expect(feedback).toMatchObject({ state: "ready" });
        expect(await (await app.call(`${endpoint(held)}/resume`, {}, browser)).json()).toEqual({ status: "approved" });
        expect(await loadCibaRequest(app.env, request.authReqId)).toMatchObject({ status: "approved", approvalMfaMethod: "push", approvalVerifiedAt: expect.any(Number) });
        expect(app.sqlite.query("SELECT methods FROM session_mfa_proofs WHERE session_token = ?").get(sessionToken(app))).toBeNull();
        const token = await app.call("/api/auth/oauth2/token", new URLSearchParams({
          grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: request.authReqId,
        }).toString(), { Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`, "Content-Type": "application/x-www-form-urlencoded" });
        expect(token.status).toBe(200);
        const { id_token } = await token.json() as { id_token: string };
        const claims = JSON.parse(Buffer.from(id_token.split(".")[1]!, "base64url").toString());
        expect(claims.acr).toBe("0");
        expect(claims.amr).toBeUndefined();
      }
    }
  } finally {
    app.sqlite.close();
  }
});

test("the browser can continue a signed OIDC sign-in POST through the check", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("after-login", CALLBACK);
  app.sqlite.query('UPDATE oauthClient SET skipConsent = 1 WHERE clientId = ?').run(clientId);
  const signed = await app.call(await authorize(clientId), undefined, { ...DOC, Cookie: "missing=1" });
  expect(signed.status).toBe(302);
  expect(location(signed).pathname).toBe("/sign-in");
  const continuation = { postLogin: true, oauth_query: location(signed).searchParams.toString() };
  const id = await opening(await app.call("/api/auth/oauth2/continue", continuation, AJAX));
  expect((await resume(app, id)).status).toBe(409);
  expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
  const issued = await resume(app, id);
  expect(issued.status).toBe(303);
  expect(location(issued).searchParams.has("code")).toBe(true);
  expect((await resume(app, id)).status).toBe(410);
  app.sqlite.close();
});

test("PAR consumes its request URI once and preserves the authorized parameters across a device check", async () => {
  const app = await startApp();
  const { clientId, clientSecret } = await app.makeApp("pushed", CALLBACK);
  app.sqlite.query('UPDATE oauthClient SET skipConsent = 1 WHERE clientId = ?').run(clientId);
  app.sqlite.query("INSERT INTO oauth_client_security_profiles (client_id, require_par, updated_at) VALUES (?, 1, 'test')").run(clientId);
  const accepted = new URL(await authorize(clientId), ORIGIN).searchParams;
  accepted.set("state", "trusted-par-state");
  expect(clientSecret).toBeDefined();
  const pushed = await app.call("/api/auth/oauth2/par", accepted.toString(), {
    "Content-Type": "application/x-www-form-urlencoded",
    Authorization: `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret!)}`)}`,
  });
  expect(pushed.status).toBe(201);
  const { request_uri } = await pushed.json() as { request_uri: string };
  const front = `/oauth2/v1/authorize?${new URLSearchParams({ client_id: clientId, request_uri, state: "changed" })}`;
  const id = await opening(await app.call(front, undefined, DOC));
  expect((await app.call(front)).status).toBe(400);
  expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
  const response = await resume(app, id);
  expect(response.status).toBe(302);
  expect(location(response).searchParams.get("state")).toBe("trusted-par-state");
  expect(location(response).searchParams.has("code")).toBe(true);
  expect((await resume(app, id)).status).toBe(410);
  app.sqlite.close();
});

test("the device screen refuses enforced posture without a Fingerprint provider", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("posture", CALLBACK);
  app.sqlite.query(`INSERT INTO device_posture_policies
    (subject, enforcement_mode, updated_by, updated_at) VALUES (?, 'enforce', 'test', 'test')`).run(`oidc:${clientId}`);
  const id = await opening(await app.call(await authorize(clientId), undefined, DOC));
  const checked = await check(app, id);
  expect(checked.status).toBe(403);
  expect(await checked.json()).toEqual({ state: "denied", error: "device_posture_denied", fix: "missing_or_expired_report" });
  expect(app.sqlite.query("SELECT reasons FROM app_openings WHERE id = ?").get(id)).toEqual({
    reasons: JSON.stringify(["device_posture_denied", "missing_or_expired_report"]),
  });
  expect((await resume(app, id)).status).toBe(403);
  app.sqlite.close();
});

test("gateway navigation resumes at its own path and uses the checked opening for subresources", async () => {
  const app = await startApp();
  const config = { slug: "checked", name: "Checked Gateway", upstream_origin: "https://gateway-upstream.example.test", secret: "a".repeat(32), require_mfa: true, mfaMaxAgeSeconds: 0 };
  expect((await app.call("/api/admin/access-gateway-apps", config)).status).toBe(201);
  expect((await app.call("/api/admin/access-gateway-apps/checked/enable", {})).status).toBe(200);
  await registerHotp(app);
  const page = "/api/gateway/proxy/checked/page?view=1";
  const id = await opening(await app.call(page, undefined, DOC));
  expect((await resume(app, id)).status).toBe(409);
  const credential = await (await app.call("/api/admin/access-gateway-apps/checked/forward-auth", undefined, {}, "GET")).json() as { value: string };
  const forwardAuth = await app.call("/api/gateway/forward-auth/checked", undefined, { "X-WorkPass-Gateway-Secret": credential.value });
  expect(forwardAuth.status).toBe(403);
  expect(await forwardAuth.json()).toMatchObject({ error: "mfa_required" });
  expect(await (await check(app, id)).json()).toMatchObject({ state: "mfa_required", bindFactor: true });
  expect((await verifyHotp(app, id, 0)).status).toBe(200);
  const ready = await resume(app, id);
  expect(ready.status).toBe(303);
  expect(ready.headers.get("location")).toBe(page);
  expect((await resume(app, id)).status).toBe(410);
  const originalFetch = globalThis.fetch;
  const forwarded: string[] = [];
  globalThis.fetch = (async (url: unknown) => { forwarded.push(String(url)); return new Response("ok"); }) as typeof fetch;
  try {
    expect((await app.call(page, undefined, DOC)).status).toBe(200);
    const active = app.sqlite.query("SELECT state, expires_at FROM app_openings WHERE id = ?").get(id);
    const expiry = app.sqlite.query('SELECT expiresAt, absoluteExpiresAt FROM "session" WHERE token = ?').get(sessionToken(app)) as { expiresAt: string; absoluteExpiresAt: string };
    expect(active).toEqual({ state: "gateway_active", expires_at: Date.parse(expiry.absoluteExpiresAt) });
    expect(Date.parse(expiry.expiresAt) - Date.now()).toBeGreaterThan(5 * 60_000);
    expect((await app.call("/api/gateway/proxy/checked/style.css", undefined, AJAX)).status).toBe(200);
    expect((await app.call("/api/gateway/proxy/checked/next", undefined, { ...DOC, "Sec-Fetch-Site": "same-origin" })).status).toBe(200);
    expect(forwarded).toEqual([`${config.upstream_origin}/page?view=1`, `${config.upstream_origin}/style.css`, `${config.upstream_origin}/next`]);
    expect(await opening(await app.call(page, undefined, DOC))).not.toBe(id);
    app.sqlite.query('UPDATE "session" SET expiresAt = ? WHERE token = ?').run(new Date(Date.now() - 1).toISOString(), sessionToken(app));
    expect((await app.call("/api/gateway/proxy/checked/style.css", undefined, AJAX)).status).toBe(401);
  } finally {
    globalThis.fetch = originalFetch;
    app.sqlite.close();
  }
});

test("a page load in a proxied app opens again once the MFA age runs out or the rule changes", async () => {
  const app = await startApp();
  const config = { slug: "aged", name: "Aged Gateway", upstream_origin: "https://aged-upstream.example.test", secret: "a".repeat(32), require_mfa: true, mfaMaxAgeSeconds: 120 };
  expect((await app.call("/api/admin/access-gateway-apps", config)).status).toBe(201);
  expect((await app.call("/api/admin/access-gateway-apps/aged/enable", {})).status).toBe(200);
  await registerHotp(app);
  expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "totp")).toBe(true);
  const link = { ...DOC, "Sec-Fetch-Site": "same-origin" };
  const enter = async (id: string, path: string) => {
    expect(await (await check(app, id)).json()).toMatchObject({ state: "ready" });
    const resumed = await resume(app, id);
    expect(resumed.status).toBe(303);
    expect(resumed.headers.get("location")).toBe(path);
    expect((await app.call(path, undefined, link)).status).toBe(200);
  };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response("ok")) as unknown as typeof fetch;
  try {
    const first = await opening(await app.call("/api/gateway/proxy/aged/", undefined, { ...DOC, "Sec-Fetch-Site": "none" }));
    await enter(first, "/api/gateway/proxy/aged/");
    expect((await app.call("/api/gateway/proxy/aged/next", undefined, link)).status).toBe(200);

    app.sqlite.query("UPDATE session_mfa_method_proofs SET verified_at = ?").run(Date.now() - 121_000);
    const again = await opening(await app.call("/api/gateway/proxy/aged/next", undefined, link));
    expect(again).not.toBe(first);
    const xhr = await app.call("/api/gateway/proxy/aged/api", undefined, AJAX);
    expect(xhr.status).toBe(403);
    expect(await xhr.json()).toEqual({ error: "mfa_required" });
    expect(await (await check(app, again)).json()).toMatchObject({ state: "mfa_required" });
    expect(await recordSessionMfaProof(app.env, sessionToken(app), app.adminId, "totp")).toBe(true);
    await enter(again, "/api/gateway/proxy/aged/next");

    app.sqlite.query("UPDATE access_gateway_apps SET mfa_max_age_seconds = 0 WHERE slug = 'aged'").run();
    const changed = await opening(await app.call("/api/gateway/proxy/aged/later", undefined, link));
    expect(await (await check(app, changed)).json()).toMatchObject({ state: "mfa_required", bindFactor: true });

    // Other refusals stay refusals: a new opening could not change them.
    app.sqlite.query("UPDATE access_gateway_apps SET require_mfa = 0, allowed_group_ids = '[\"g-none\"]' WHERE slug = 'aged'").run();
    const refused = await app.call("/api/gateway/proxy/aged/later", undefined, link);
    expect(refused.status).toBe(403);
    expect(refused.headers.has("location")).toBe(false);
  } finally {
    globalThis.fetch = originalFetch;
    app.sqlite.close();
  }
});

test("admin APIs validate MFA ages and keep the age on unrelated policy and assignment writes", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("age-policy", CALLBACK);
  const path = "/api/admin/app-access-policies";
  const subject = `oidc:${clientId}`;
  const save = (mfaMaxAgeSeconds?: unknown) => app.call(path, { subject, requireMfa: true, mfaMaxAgeSeconds }, {}, "PUT");
  for (const invalid of [false, "60", 59, -1, 60.1, 86401]) expect((await save(invalid)).status).toBe(400);
  expect(await (await save(0)).json()).toMatchObject({ policy: { mfaMaxAgeSeconds: 0 } });
  expect(await (await save()).json()).toMatchObject({ policy: { mfaMaxAgeSeconds: 0 } });
  const assignment = "/api/admin/applications/age-policy/assignment";
  expect(await (await app.call(assignment)).json()).toMatchObject({ mfaMaxAgeSeconds: 0 });
  expect((await app.call(assignment, { mode: "everyone", mfaMaxAgeSeconds: 13 }, {}, "PUT")).status).toBe(400);
  expect(await (await app.call(assignment, { mode: "everyone", mfaMaxAgeSeconds: 900 }, {}, "PUT")).json()).toMatchObject({ mfaMaxAgeSeconds: 900 });
  expect(await (await app.call(assignment, { mode: "everyone" }, {}, "PUT")).json()).toMatchObject({ mfaMaxAgeSeconds: 900 });
  const { policies } = await (await app.call(path)).json() as { policies: unknown[] };
  expect(policies).toContainEqual(expect.objectContaining({ subject, mfaMaxAgeSeconds: 900 }));
  app.sqlite.close();
});

test("phone approval is a choice for an app, never for WorkPass itself: the approving phone has to sign in there first", async () => {
  const app = await startApp();
  const { clientId } = await app.makeApp("phone-policy", CALLBACK);
  const save = (id: string, mfaMethods: string[]) => app.call("/api/admin/app-access-policies", { subject: `oidc:${id}`, requireMfa: true, mfaMethods }, {}, "PUT");
  expect((await save(clientId, ["push"])).status).toBe(200);
  const portal = await workpassClientId(app.env);
  for (const methods of [["push"], ["totp", "push"]]) expect((await save(portal, methods)).status).toBe(400);
  expect((await save(portal, ["totp"])).status).toBe(200);
  app.sqlite.close();
});
