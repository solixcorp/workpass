import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import worker from "../../src/index";
import type { PairingClaim, PairingPlayback, PairingStart, PairingStatus, Round } from "../../src/mfa/pairing-contract";
import { cleanupPushPairings } from "../../src/mfa/push-schema";
import { hashSessionToken } from "../../src/users/login-history";
import { createTestD1 } from "../test-d1";
import { PHONE_UA } from "../oauth/ciba-device";
import { APP_DETAILS, PAIRINGS, PC_UA, pairingTestSession, readSignature } from "./pairing-helper";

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
type Role = "pc" | "tab" | "app" | "sibling" | "other";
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
  return { ...opened, id: opened.status.id, path: `${PAIRINGS}/${opened.status.id}` };
}

async function join(opened: Awaited<ReturnType<typeof start>>) {
  return answer<PairingStatus>(call("tab", `${opened.path}/join`, { ...APP_DETAILS, key: opened.key }));
}

function claim(path: string, role: Role = "app", agent = PHONE_UA, body: Record<string, unknown> = {}) {
  return call(role, `${path}/claim`, { ...APP_DETAILS, publicKeyJwk: jwk, ...body }, agent);
}

async function positioned() {
  const opened = await start();
  expect((await join(opened)).state).toBe("install");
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

beforeAll(async () => {
  const migration = await worker.fetch(new Request(`${ORIGIN}/_internal/migrate`, {
    method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` },
  }), env, ctx);
  expect(migration.status).toBe(200);
  for (const kind of ["owner", "other"] as const) {
    const { user } = await createAuth(env).api.createUser({ body: { name: "Pairing test", email: `${kind}@workpass.example.test`, password: "Pairing-Test-Only-Password-01", role: "user", data: { emailVerified: true } } });
    if (kind === "owner") userId = user.id;
    const roles = kind === "owner" ? ["pc", "tab", "app", "sibling"] as const : ["other"] as const;
    for (const role of roles) sessions[role] = await pairingTestSession(env, user.id);
  }
  pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
});

beforeEach(() => {
  for (const table of ["mfa_push_pairings", "mfa_push_devices", "mfa_enroll_gates"]) sqlite.query(`DELETE FROM ${table}`).run();
  sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'push_pairing:%'").run();
  sqlite.query("INSERT INTO mfa_enroll_gates (session_token, user_id, password_at, second_at) VALUES (?, ?, ?, ?)")
    .run(sessions.pc.token, userId, Date.now(), Date.now());
});

describe("multi-device approval device registration", () => {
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
    await refused(call("tab", PAIRINGS, {}), 403, "computer_only");
    await refused(call("sibling", PAIRINGS, {}, PC_UA), 403, "mfa_required");
    await refused(call("pc", PAIRINGS, {}, PC_UA, "https://other.example.test"), 403, "invalid_origin");
    expect(await answer(current())).toBeNull();
    await refused(call("app", DEVICES, deviceBody()), 403, "pairing_required");
    await refused(call("pc", DEVICES, deviceBody()), 403, "phone_only");
    const opened = await start();
    await refused(call("pc", PAIRINGS, {}), 409, "live_pairing");
    await refused(call("pc", `${opened.path}/play`, ONE), 409, "out_of_order");
    await refused(claim(opened.path), 409, "not_joined");
    expect(await answer(current())).toBeNull();
  });

  test("the QR is same-account and one join, and app recovery is kind, OS and installed-app bound", async () => {
    const opened = await start();
    await refused(call("other", `${opened.path}/join`, { key: opened.key }), 403, "wrong_account");
    await refused(call("pc", `${opened.path}/join`, { key: opened.key }, PHONE_UA), 403, "wrong_session");
    const malformed = `${opened.key[0] === "A" ? "B" : "A"}${opened.key.slice(1)}`;
    await refused(call("tab", `${opened.path}/join`, { key: malformed }), 403, "invalid_key");
    const stored = sqlite.query("SELECT key_hash, pc_hash FROM mfa_push_pairings WHERE id = ?").get(opened.id);
    expect(stored).toEqual({ key_hash: await hashSessionToken(opened.key), pc_hash: await hashSessionToken(sessions.pc.token) });
    await join(opened);
    expect(await answer(current("other"))).toBeNull();
    expect(await answer(current("app", ANDROID))).toBeNull();
    await refused(call("sibling", `${opened.path}/join`, { key: opened.key }), 409, "out_of_order");
    await refused(claim(opened.path, "app", ANDROID), 403, "wrong_device");
    await refused(claim(opened.path, "app", IPAD), 403, "wrong_device");
    await refused(claim(opened.path, "app", PHONE_UA, { standalone: false }), 403, "standalone_required");
    expect(await answer(current())).toMatchObject({ state: "install", id: opened.id });
    const result = await answer<PairingClaim>(claim(opened.path));
    expect(result.status.state).toBe("position");
    expect(await answer(current())).toMatchObject({ state: "position" });
    expect(await answer(current("tab"))).toBeNull();
    await refused(claim(opened.path, "sibling"), 403, "wrong_session");
    await refused(call("tab", `${opened.path}/ready`, ONE), 403, "wrong_session");
    await refused(call("other", opened.path), 403, "wrong_account");
    expect(sqlite.query("SELECT key_hash FROM mfa_push_pairings WHERE id = ?").get(opened.id)).toEqual({ key_hash: null });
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
    await refused(submit(path, id, ONE, first.code, "tab"), 403, "wrong_session");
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
    await refused(call("tab", DEVICES, deviceBody(id)), 403, "wrong_session");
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
  });

  test("only the initiating PC or claimed app can reset a live round for movement", async () => {
    const { id, path } = await positioned();
    const moved = { ...ONE, reason: "moved" };
    await refused(call("pc", `${path}/retry`, moved), 409, "out_of_order");
    await answer(call("app", `${path}/ready`, ONE));
    await refused(call("tab", `${path}/retry`, moved), 403, "wrong_session");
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

  test("expired rounds, the install deadline, and cancellation on either side close the relevant path", async () => {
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
    await refused(call("tab", `${expired.path}/join`, { key: expired.key }), 410, "expired");
    expect(await answer(call("pc", expired.path))).toMatchObject({ state: "expired" });
    const fresh = await start();
    expect(await answer(call("pc", `${fresh.path}/cancel`, {}))).toMatchObject({ state: "cancelled" });
    await cleanupPushPairings(env, Date.now() + 60 * 60_000);
    expect(sqlite.query("SELECT COUNT(*) AS n FROM mfa_push_pairings").get()).toEqual({ n: 0 });
  });

  test("starting too often returns a machine-readable rate limit", async () => {
    for (let index = 0; index < 8; index++) {
      const opened = await start();
      await answer(call("pc", `${opened.path}/cancel`, {}));
    }
    const limited = await call("pc", PAIRINGS, {});
    expect(Number(limited.headers.get("Retry-After"))).toBeGreaterThan(0);
    await refused(Promise.resolve(limited), 429, "limit");
  });
});
