import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import worker from "../../src/index";
import type { PairingClaim, PairingPlayback, PairingStart, PairingStatus, Round } from "../../src/mfa/pairing-contract";
import { cleanupPushPairings } from "../../src/mfa/push-schema";
import { generateVapidKeys } from "../../src/mfa/web-push";
import { clearSetting, saveSetting } from "../../src/settings/store";
import { hashSessionToken } from "../../src/users/login-history";
import { createTestD1 } from "../test-d1";
import { PHONE_UA } from "../oauth/ciba-device";
import { APP_DETAILS, PAIRINGS, PC_UA, pairingTestSession, readSignature } from "./pairing-helper";
import { browserSubscription } from "./push-helpers";

const ORIGIN = "https://workpass.example.test";
const { db, sqlite } = createTestD1();
const env = { DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "pairing-test-secret-abcdefghijklmnopqrstuvwxyz",
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "pairing-migration-token-abcdefghijklmnopqrstuvw" } as unknown as Env;
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const IPAD = "Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 Version/18.2 Mobile/15E148 Safari/604.1";
const ANDROID = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36";
const DEVICES = "/mfa/push/devices";
const ONE = { attempt: 1, round: 1 } as const;
const TWO = { attempt: 1, round: 2 } as const;
type Role = "pc" | "app" | "sibling" | "other";
const sessions = {} as Record<Role, Awaited<ReturnType<typeof pairingTestSession>>>;
let userId = "";
let pair: CryptoKeyPair;
let jwk: JsonWebKey;

function call(role: Role, path: string, body?: Record<string, unknown>, userAgent = role === "pc" ? PC_UA : PHONE_UA, origin = ORIGIN) {
  const headers = { Cookie: sessions[role].cookie, Origin: origin, "User-Agent": userAgent, "Content-Type": "application/json" };
  return worker.fetch(new Request(`${ORIGIN}/api${path}`, {
    method: body === undefined ? "GET" : "POST", headers, body: body === undefined ? undefined : JSON.stringify(body),
  }), env, ctx);
}

async function answer<T>(result: Promise<Response>, status = 200): Promise<T> {
  const response = await result;
  const body = await response.json();
  expect({ status: response.status, body: response.status === status ? undefined : body }).toEqual({ status, body: undefined });
  return body as T;
}

async function refused(result: Promise<Response>, status: number, reason: string) {
  expect(await answer(result, status)).toMatchObject({ reason });
}

async function start() {
  const response = await call("pc", PAIRINGS, {});
  expect(response.headers.get("Cache-Control")).toContain("no-store");
  expect(response.status).toBe(201);
  const opened = await response.json() as PairingStart;
  expect(opened.status).toMatchObject({ state: "waiting_phone", phone: null });
  if (opened.status.mode === "qr") expect(opened.qr).toMatch(/^[A-Za-z0-9_-]{43}$/);
  else expect(opened).toEqual({ status: expect.objectContaining({ mode: "colour" }) });
  return { ...opened, id: opened.status.id, path: `${PAIRINGS}/${opened.status.id}` };
}

function claim(path: string, role: Role = "app", agent = PHONE_UA, body: Record<string, unknown> = {}) {
  return call(role, `${path}/claim`, { ...APP_DETAILS, publicKeyJwk: jwk, ...body }, agent);
}

async function positioned() {
  const opened = await start();
  const claimed = await answer<PairingClaim>(claim(opened.path));
  expect(claimed.status).toMatchObject({ state: "position", phone: { kind: "phone", os: "ios", width: 393, height: 852, pixelRatio: 3 } });
  return opened;
}

async function play(path: string, round: Round) {
  return answer<PairingPlayback>(call("pc", `${path}/play`, round));
}

async function submit(path: string, id: string, round: Round, code: string, role: Role = "app") {
  const signature = await readSignature(pair.privateKey, id, round, code);
  return call(role, `${path}/read`, { ...round, code, signature });
}

const current = (role: Role = "app", agent = PHONE_UA) => call(role, `${PAIRINGS}/current?standalone=1&touchPoints=5`, undefined, agent);
const deviceBody = (id?: string) => ({ label: "Test phone", publicKeyJwk: jwk, standalone: true, touchPoints: 5, pairingId: id });
const auditCount = (action: string) => sqlite.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = ?")
  .get(`mfa.push.pairing.${action}`) as { n: number };

function grantStart(role: Role) {
  sqlite.query("INSERT INTO mfa_enroll_gates (session_token, user_id, password_at, second_at) VALUES (?, ?, ?, ?)")
    .run(sessions[role].token, userId, Date.now(), Date.now());
}

beforeAll(async () => {
  const migration = await worker.fetch(new Request(`${ORIGIN}/_internal/migrate`, {
    method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` },
  }), env, ctx);
  expect(migration.status).toBe(200);
  for (const kind of ["owner", "other"] as const) {
    const { user } = await createAuth(env).api.createUser({ body: { name: "Pairing test", email: `${kind}@workpass.example.test`, password: "Pairing-Test-Only-Password-01", role: "user", data: { emailVerified: true } } });
    if (kind === "owner") userId = user.id;
    const roles = kind === "owner" ? ["pc", "app", "sibling"] as const : ["other"] as const;
    for (const role of roles) sessions[role] = await pairingTestSession(env, user.id);
  }
  pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
});

beforeEach(async () => {
  delete env.MFA_PUSH_COLOUR_CHECK;
  delete env.WEB_PUSH_VAPID_PUBLIC_KEY;
  delete env.WEB_PUSH_VAPID_PRIVATE_KEY;
  await clearSetting(env, "mfa.push_colour_check");
  for (const table of ["mfa_push_pairings", "mfa_push_devices", "mfa_enroll_gates"]) sqlite.query(`DELETE FROM ${table}`).run();
  sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'push_pairing:%'").run();
  grantStart("pc");
});

describe("QR approval device registration", () => {
  test("only the freshly authorized starting session can recover the QR, and changing the setting only affects new starts", async () => {
    const { id, path, qr, status } = await start();
    expect(status.mode).toBe("qr");
    await saveSetting(env, "mfa.push_colour_check", "on", userId);
    expect(await answer(call("pc", PAIRINGS, {}))).toEqual({ status: { ...status, now: expect.any(Number) }, qr });
    grantStart("sibling");
    await refused(call("sibling", PAIRINGS, {}, PC_UA), 409, "live_pairing");
    await refused(call("sibling", path, undefined, PC_UA), 403, "wrong_session");
    await refused(claim(path, "other", PHONE_UA, { qr }), 403, "wrong_account");
    await refused(claim(path, "pc", PHONE_UA, { qr }), 403, "wrong_session");
    for (const request of [current(), call("pc", path)]) {
      expect(await answer(request)).toEqual({ ...status, now: expect.any(Number) });
    }
    sqlite.query("DELETE FROM mfa_enroll_gates").run();
    await refused(call("pc", PAIRINGS, {}), 403, "mfa_required");
    expect(await answer(claim(path, "app", PHONE_UA, { qr }))).toMatchObject({ status: { mode: "qr", state: "verified" } });
    await answer(call("pc", `${path}/cancel`, {}));
    grantStart("pc");
    const next = await start();
    expect(next.status.mode).toBe("colour");
    await clearSetting(env, "mfa.push_colour_check");
    expect(await answer(call("pc", PAIRINGS, {}))).toEqual({ status: { ...next.status, now: expect.any(Number) } });
    await refused(claim(next.path, "app", ANDROID, { standalone: false, qr }), 403, "standalone_required");
    expect(await answer(claim(next.path))).toMatchObject({ status: { mode: "colour", state: "position" } });
    expect(id).not.toBe(next.id);
  });

  test("missing and incorrect QR values spend the claim budget and audit only the failure", async () => {
    const { path, qr } = await start();
    const wrong = `${qr![0] === "A" ? "B" : "A"}${qr!.slice(1)}`;
    const failures = auditCount("invalid_qr").n;
    await refused(claim(path), 403, "invalid_qr");
    for (let i = 1; i < 20; i++) await refused(claim(path, "app", PHONE_UA, { qr: wrong }), 403, "invalid_qr");
    await refused(claim(path, "app", PHONE_UA, { qr }), 429, "limit");
    expect(auditCount("invalid_qr").n).toBe(failures + 20);
    expect(await answer(call("pc", path))).toMatchObject({ state: "waiting_phone", phone: null });
    const audit = sqlite.query("SELECT * FROM audit_events WHERE event_type LIKE 'mfa.push.pairing.%'").all();
    expect(audit).toContainEqual(expect.objectContaining({ event_type: "mfa.push.pairing.invalid_qr", outcome: "failure" }));
    const stored = JSON.stringify([audit, sqlite.query("SELECT * FROM mfa_push_pairings").all()]);
    expect(stored).not.toContain(wrong);
    expect(stored).not.toContain(qr!);
  });

  test("one claim verifies and binds the session and key for two minutes without optical rounds", async () => {
    const { path, id, qr } = await start();
    const result = await answer<PairingClaim>(claim(path, "app", PHONE_UA, { qr }));
    expect(result).toEqual({ status: expect.objectContaining({ mode: "qr", state: "verified", roundExpiresAt: null }), notifications: null });
    expect(result.status.expiresAt - result.status.now).toBeCloseTo(120_000, -3);
    await refused(claim(path, "sibling", PHONE_UA, { qr }), 403, "wrong_session");
    await refused(claim(path), 403, "invalid_qr");
    const otherKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const publicKeyJwk = await crypto.subtle.exportKey("jwk", otherKey.publicKey);
    await refused(claim(path, "app", PHONE_UA, { qr, publicKeyJwk }), 403, "wrong_device");
    await refused(call("app", DEVICES, { ...deviceBody(id), publicKeyJwk }), 403, "wrong_device");
    const repeat = await answer<PairingClaim>(claim(path, "app", PHONE_UA, { qr }));
    expect(repeat.status.expiresAt).toBe(result.status.expiresAt);
    for (const action of ["ready", "read", "retry"]) await refused(call("app", `${path}/${action}`, ONE), 409, "out_of_order");
    await refused(call("pc", `${path}/play`, ONE), 409, "out_of_order");
    await refused(call("app", DEVICES, { ...deviceBody(id), standalone: false }), 403, "standalone_required");
    await answer(call("app", DEVICES, deviceBody(id)), 201);
    await refused(claim(path, "app", PHONE_UA, { qr }), 409, "reused");
    await refused(call("app", DEVICES, deviceBody(id)), 409, "reused");
    const next = await start();
    await refused(claim(next.path, "app", PHONE_UA, { qr }), 403, "invalid_qr");
  });

  test("two simultaneous QR claims from separate sessions can enroll only the winner", async () => {
    const { path, id, qr } = await start();
    const responses = await Promise.all([claim(path, "app", PHONE_UA, { qr }), claim(path, "sibling", PHONE_UA, { qr })]);
    expect(responses.map((response) => response.status).sort()).toEqual([200, 403]);
    const winner = responses[0]!.ok ? "app" : "sibling";
    const loser = winner === "app" ? "sibling" : "app";
    await refused(call(loser, DEVICES, deviceBody(id)), 403, "wrong_session");
    await answer(call(winner, DEVICES, deviceBody(id)), 201);
  });

  test("Android can enroll from its browser with notifications, iOS and iPadOS require installation", async () => {
    const keys = await generateVapidKeys();
    env.WEB_PUSH_VAPID_PUBLIC_KEY = keys.publicKey;
    env.WEB_PUSH_VAPID_PRIVATE_KEY = keys.privateKey;
    const { path, id, qr } = await start();
    const browser = { qr, standalone: false };
    for (const agent of [PHONE_UA, IPAD]) await refused(claim(path, "app", agent, browser), 403, "standalone_required");
    const result = await answer<PairingClaim>(claim(path, "app", ANDROID, browser));
    expect(result.notifications).toEqual({ publicKey: keys.publicKey });
    expect(await answer(call("app", `${PAIRINGS}/current?standalone=0&touchPoints=5`, undefined, ANDROID)))
      .toEqual({ ...result.status, now: expect.any(Number) });
    const body = { ...deviceBody(id), standalone: false };
    await refused(call("app", DEVICES, body, ANDROID), 400, "notifications_required");
    const { endpoint, p256dh, auth } = await browserSubscription();
    const enrolled = await answer(call("app", DEVICES, { ...body, subscription: { endpoint, keys: { p256dh, auth } } }, ANDROID), 201);
    expect(enrolled).toMatchObject({ device: { id, os: "android", standalone: false, push: true } });
  });

  test("cancelled and expired codes and an expired finish window cannot enroll", async () => {
    const cancelled = await start();
    await answer(call("pc", `${cancelled.path}/cancel`, {}));
    await refused(claim(cancelled.path, "app", PHONE_UA, { qr: cancelled.qr }), 409, "cancelled");
    const expired = await start();
    sqlite.query("UPDATE mfa_push_pairings SET expires_at = ? WHERE id = ?").run(Date.now() - 1, expired.id);
    await refused(claim(expired.path, "app", PHONE_UA, { qr: expired.qr }), 410, "expired");
    const { path, id, qr } = await start();
    await answer(claim(path, "app", PHONE_UA, { qr }));
    sqlite.query("UPDATE mfa_push_pairings SET finish_expires_at = ? WHERE id = ?").run(Date.now() - 1, id);
    await refused(claim(path, "app", PHONE_UA, { qr }), 410, "expired");
    await refused(call("app", DEVICES, deviceBody(id)), 410, "expired");
  });
});

describe("multi-device approval device registration", () => {
  beforeEach(() => { env.MFA_PUSH_COLOUR_CHECK = "on"; });

  // Chromium names its platform on every computer; Safari and Firefox send no such header.
  test.each([
    ["Chrome on a Mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", '"macOS"'],
    ["Safari on a Mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15", null],
    ["Firefox on a Mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0", null],
    ["Edge on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", '"Windows"'],
    ["Chrome on Linux", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", '"Linux"'],
  ])("%s starts a registration", async (_name, agent, platform) => {
    const response = await worker.fetch(new Request(`${ORIGIN}/api${PAIRINGS}`, {
      method: "POST", body: JSON.stringify({ touchPoints: 0 }),
      headers: { Cookie: sessions.pc.cookie, Origin: ORIGIN, "Content-Type": "application/json", "User-Agent": agent, ...(platform ? { "Sec-CH-UA-Platform": platform } : {}) },
    }), env, ctx);
    expect(response.status).toBe(201);
  });

  test("requires a computer with a fresh enrollment grant and rejects phone-only and direct registration", async () => {
    await refused(call("app", PAIRINGS, {}), 403, "computer_only");
    await refused(call("sibling", PAIRINGS, {}, PC_UA), 403, "mfa_required");
    await refused(call("pc", PAIRINGS, {}, PC_UA, "https://other.example.test"), 403, "invalid_origin");
    expect(await answer(current())).toBeNull();
    await refused(call("app", DEVICES, deviceBody()), 403, "pairing_required");
    await refused(call("pc", DEVICES, deviceBody()), 403, "phone_only");
    const opened = await start();
    const starts = auditCount("start").n;
    expect(await answer(call("pc", PAIRINGS, {}))).toEqual({ status: { ...opened.status, now: expect.any(Number) } });
    expect(auditCount("start").n).toBe(starts);
    grantStart("sibling");
    expect(await answer(call("sibling", PAIRINGS, {}, PC_UA), 409)).toEqual({ error: "live_pairing", reason: "live_pairing" });
    await refused(call("pc", `${opened.path}/play`, ONE), 409, "out_of_order");
    sqlite.query("DELETE FROM mfa_enroll_gates WHERE session_token = ?").run(sessions.pc.token);
    await refused(call("pc", PAIRINGS, {}), 403, "mfa_required");
  });

  test("only a standalone phone or tablet on the same account can find and claim a waiting pairing", async () => {
    const opened = await start();
    await refused(call("app", `${PAIRINGS}/current`), 403, "standalone_required");
    await refused(current("app", PC_UA), 403, "phone_only");
    expect(await answer(current("other"))).toBeNull();
    expect(await answer(current("pc"))).toBeNull();
    for (const agent of [PHONE_UA, ANDROID, IPAD]) {
      expect(await answer(current("app", agent))).toEqual({ ...opened.status, now: expect.any(Number) });
    }
    await refused(call("app", opened.path), 403, "wrong_session");
    await refused(call("app", `${opened.path}/cancel`, {}), 403, "wrong_session");
    await refused(claim(opened.path, "other"), 403, "wrong_account");
    await refused(claim(opened.path, "pc"), 403, "wrong_session");
    await refused(claim(opened.path, "app", PC_UA), 403, "phone_only");
    await refused(claim(opened.path, "app", PHONE_UA, { standalone: false }), 403, "standalone_required");
    const result = await answer<PairingClaim>(claim(opened.path, "app", IPAD));
    expect(result).toEqual({
      status: { ...opened.status, state: "position", now: expect.any(Number), phone: expect.objectContaining({ kind: "tablet", os: "ipados" }) },
      notifications: null,
    });
    expect(await answer(call("pc", PAIRINGS, {}))).toEqual({ status: { ...result.status, now: expect.any(Number) } });
    expect(await answer(current("app", IPAD))).toMatchObject({ state: "position" });
    expect(await answer(current("app", ANDROID))).toBeNull();
    expect(await answer(current("sibling", IPAD))).toBeNull();
    await refused(claim(opened.path, "sibling"), 403, "wrong_session");
    await refused(call("sibling", opened.path), 403, "wrong_session");
    await refused(call("sibling", `${opened.path}/cancel`, {}), 403, "wrong_session");
    await refused(call("other", opened.path), 403, "wrong_account");
    expect(await answer(call("pc", `${opened.path}/cancel`, {}))).toMatchObject({ state: "cancelled" });
  });

  test("concurrent claims bind one session and key and create one audit event", async () => {
    const { id, path } = await start();
    const claims = auditCount("claim").n;
    const roles = ["app", "sibling", "app"] as const;
    const responses = await Promise.all(roles.map(role => claim(path, role)));
    const winner = roles[responses.findIndex(response => response.ok)]!;
    expect(winner).toBeDefined();
    for (const [index, response] of responses.entries()) {
      if (roles[index] === winner) {
        expect(await answer(Promise.resolve(response))).toMatchObject({ status: { id, state: "position" } });
      } else {
        await refused(Promise.resolve(response), 403, "wrong_session");
      }
    }
    const repeat = await answer<PairingClaim>(claim(path, winner, PHONE_UA, { screen: { width: 800, height: 900, pixelRatio: 2 } }));
    expect(repeat.status.phone).toMatchObject(APP_DETAILS.screen);
    const different = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    await refused(claim(path, winner, PHONE_UA, { publicKeyJwk: await crypto.subtle.exportKey("jwk", different.publicKey) }), 403, "wrong_device");
    expect(sqlite.query("SELECT app_hash, phone_kind, phone_os FROM mfa_push_pairings WHERE id = ?").get(id))
      .toEqual({ app_hash: await hashSessionToken(sessions[winner].token), phone_kind: "phone", phone_os: "ios" });
    expect(auditCount("claim").n).toBe(claims + 1);
  });

  test("only the starting session gets optical codes, only the installed key can read, and two rounds authorize one insert", async () => {
    const { id, path } = await positioned();
    await refused(call("app", DEVICES, deviceBody(id)), 403, "pairing_required");
    await refused(call("app", `${path}/play`, ONE), 403, "wrong_session");
    await refused(call("sibling", `${path}/play`, ONE, PC_UA), 403, "wrong_session");
    await refused(call("pc", `${path}/play`, TWO), 409, "out_of_order");
    await refused(call("pc", `${path}/play`, ONE), 409, "out_of_order");
    await refused(submit(path, id, ONE, "123456"), 409, "out_of_order");
    expect(await answer(call("app", `${path}/ready`, ONE))).toMatchObject({ state: "ready" });
    const first = await play(path, ONE);
    await refused(call("pc", `${path}/play`, ONE), 409, "out_of_order");
    await refused(submit(path, id, ONE, first.code, "sibling"), 403, "wrong_session");
    await refused(call("app", `${path}/read`, { ...ONE, code: first.code, signature: "x" }), 403, "invalid_signature");
    expect(await answer(call("app", path))).not.toHaveProperty("code");
    expect(await answer(call("pc", path))).not.toHaveProperty("code");
    expect(await answer(submit(path, id, ONE, first.code))).toMatchObject({ state: "ready", round: 2 });
    await refused(submit(path, id, ONE, first.code), 409, "out_of_order");
    await refused(call("app", DEVICES, deviceBody(id)), 403, "pairing_required");
    const second = await play(path, TWO);
    expect(second.code).not.toBe(first.code);
    expect(await answer(submit(path, id, TWO, second.code))).toMatchObject({ state: "verified" });
    await refused(call("other", DEVICES, deviceBody(id)), 403, "wrong_account");
    await refused(call("sibling", DEVICES, deviceBody(id)), 403, "wrong_session");
    await refused(call("app", DEVICES, deviceBody(id), ANDROID), 403, "wrong_device");
    await refused(call("app", DEVICES, { ...deviceBody(id), standalone: false }), 403, "standalone_required");
    const different = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    await refused(call("app", DEVICES, { ...deviceBody(id), publicKeyJwk: await crypto.subtle.exportKey("jwk", different.publicKey) }), 403, "wrong_device");
    const competing = await Promise.all([call("app", DEVICES, deviceBody(id)), call("app", DEVICES, deviceBody(id))]);
    expect(competing.map((response) => response.status).sort()).toEqual([201, 409]);
    expect(await answer(call("pc", path))).toMatchObject({ state: "complete" });
    await refused(call("app", DEVICES, deviceBody(id)), 409, "reused");
    expect(sqlite.query("SELECT COUNT(*) AS n FROM mfa_push_devices").get()).toEqual({ n: 1 });
    const audit = sqlite.query("SELECT event_type, event_context FROM audit_events WHERE event_type LIKE 'mfa.push.pairing.%'").all();
    expect(audit).toContainEqual(expect.objectContaining({ event_type: "mfa.push.pairing.verify" }));
    expect(JSON.stringify(audit)).not.toContain(sessions.app.token);
    expect(await answer(current())).toMatchObject({ id, state: "complete" });
    const next = await start();
    sqlite.query("UPDATE mfa_push_pairings SET expires_at = ? WHERE id = ?").run(next.status.expiresAt + 1_000, id);
    expect(await answer(current())).toMatchObject({ id: next.id, state: "waiting_phone" });
    await answer(claim(next.path));
    expect(await answer(current())).toMatchObject({ id: next.id, state: "position" });
  });

  test("only the initiating PC or claimed app can reset a live round for movement", async () => {
    const { id, path } = await positioned();
    const moved = { ...ONE, reason: "moved" };
    await refused(call("pc", `${path}/retry`, moved), 409, "out_of_order");
    await answer(call("app", `${path}/ready`, ONE));
    await refused(call("sibling", `${path}/retry`, moved), 403, "wrong_session");
    await refused(call("pc", `${path}/retry`, ONE), 403, "wrong_session");
    await refused(call("app", `${path}/retry`, { ...ONE, reason: "wrong_colours" }), 400, "invalid_request");
    await refused(call("app", `${path}/retry`, { ...moved, unreadable: true }), 400, "invalid_request");
    await refused(call("app", `${path}/retry`, { ...moved, attempt: 9 }), 400, "invalid_request");
    expect(await answer(call("pc", `${path}/retry`, moved))).toMatchObject({ state: "position", reason: "moved", attempt: 2, round: 1 });
    await refused(call("pc", `${path}/retry`, moved), 409, "out_of_order");
    const next = { attempt: 2, round: 1 } as const;
    await answer(call("app", `${path}/ready`, next));
    const first = await play(path, next);
    await answer(submit(path, id, next, first.code));
    const second = { attempt: 2, round: 2 } as const;
    await play(path, second);
    const competitors = await Promise.all((["app", "pc"] as const).map(role => call(role, `${path}/retry`, { ...second, reason: "moved" })));
    expect(competitors.map(res => res.status).sort()).toEqual([200, 409]);
    for (const role of ["app", "pc"] as const) {
      expect(await answer(call(role, path))).toMatchObject({ state: "position", reason: "moved", attempt: 3, round: 1, roundExpiresAt: null });
    }
    expect(sqlite.query("SELECT code FROM mfa_push_pairings WHERE id = ?").get(id)).toEqual({ code: null });
    expect(sqlite.query("SELECT count(*) AS n FROM audit_events WHERE event_type = 'mfa.push.pairing.moved'").get()).toEqual({ n: 2 });
  });

  test("wrong colours spend an attempt, clear the code, and reset both rounds", async () => {
    const { id, path } = await positioned();
    const tags: number[] = [];
    for (let attempt = 1; attempt <= 8; attempt++) {
      const round = { attempt, round: 1 } as const;
      await answer(call("app", `${path}/ready`, round));
      const frame = await play(path, round);
      tags.push(Number.parseInt(frame.code.slice(0, 2), 16) >> 5);
      const wrong = `${frame.code[0] === "0" ? "1" : "0"}${frame.code.slice(1)}`;
      const result = await answer<PairingStatus>(submit(path, id, round, wrong));
      expect(result).toMatchObject({ state: attempt === 8 ? "failed" : "position", round: 1, reason: "wrong_colours" });
      expect(sqlite.query("SELECT code FROM mfa_push_pairings WHERE id = ?").get(id)).toEqual({ code: null });
    }
    expect(tags).toEqual([0, 2, 4, 6, 0, 2, 4, 6]);
    await refused(call("app", `${path}/ready`, { attempt: 8, round: 1 }), 409, "attempts_exhausted");
    await refused(call("app", DEVICES, deviceBody(id)), 409, "attempts_exhausted");
  });

  test("a rear-camera restart in round two requires both new reads, and finish is time-limited", async () => {
    const { id, path } = await positioned();
    await answer(call("app", `${path}/ready`, ONE));
    const first = await play(path, ONE);
    await answer(submit(path, id, ONE, first.code));
    expect(await answer(call("app", `${path}/retry`, { ...TWO, unreadable: true }))).toMatchObject({ state: "position", attempt: 2, round: 1, reason: "unreadable" });
    await refused(call("pc", `${path}/play`, { attempt: 2, round: 2 }), 409, "out_of_order");
    await answer(call("app", `${path}/ready`, { attempt: 2, round: 1 }));
    const fresh = await play(path, { attempt: 2, round: 1 });
    expect(fresh.code).not.toBe(first.code);
    await answer(submit(path, id, fresh, fresh.code));
    const second = await play(path, { attempt: 2, round: 2 });
    await answer(submit(path, id, second, second.code));
    sqlite.query("UPDATE mfa_push_pairings SET finish_expires_at = ? WHERE id = ?").run(Date.now() - 1, id);
    await refused(call("app", DEVICES, deviceBody(id)), 410, "expired");
    expect(sqlite.query("SELECT COUNT(*) AS n FROM mfa_push_devices").get()).toEqual({ n: 0 });
  });

  test("expired rounds, the pairing deadline, and cancellation on either side close the relevant path", async () => {
    const { id, path } = await positioned();
    await answer(call("app", `${path}/ready`, ONE));
    const played = await play(path, ONE);
    await refused(call("app", `${path}/retry`, ONE), 409, "out_of_order");
    sqlite.query("UPDATE mfa_push_pairings SET round_expires_at = ? WHERE id = ?").run(Date.now() - 1, id);
    expect(await answer(submit(path, id, ONE, played.code))).toMatchObject({ state: "position", attempt: 2, reason: "round_expired" });
    await refused(call("sibling", `${path}/cancel`, {}), 403, "wrong_session");
    expect(await answer(call("app", `${path}/cancel`, {}))).toMatchObject({ state: "cancelled" });
    await refused(call("app", DEVICES, deviceBody(id)), 409, "cancelled");
    const expired = await start();
    sqlite.query("UPDATE mfa_push_pairings SET expires_at = ? WHERE id = ?").run(Date.now() - 1, expired.id);
    await refused(claim(expired.path), 410, "expired");
    expect(await answer(current())).toBeNull();
    expect(await answer(call("pc", expired.path))).toMatchObject({ state: "expired" });
    const fresh = await start();
    expect(await answer(call("pc", `${fresh.path}/cancel`, {}))).toMatchObject({ state: "cancelled" });
    await cleanupPushPairings(env, Date.now() + 60 * 60_000);
    expect(sqlite.query("SELECT COUNT(*) AS n FROM mfa_push_pairings").get()).toEqual({ n: 0 });
  });

  test("resuming uses the start budget", async () => {
    const { id } = await start();
    for (let index = 1; index < 8; index++) {
      expect(await answer(call("pc", PAIRINGS, {}))).toMatchObject({ status: { id } });
    }
    const limited = await call("pc", PAIRINGS, {});
    expect(Number(limited.headers.get("Retry-After"))).toBeGreaterThan(0);
    await refused(Promise.resolve(limited), 429, "limit");
  });
});
