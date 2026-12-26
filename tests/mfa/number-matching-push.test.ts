import { beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import worker from "../../src/index";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import { ensurePushMfaSchema } from "../../src/mfa/push-schema";
import { base64url } from "../../src/mfa/push-store";
import { pushMfaRoutes } from "../../src/mfa/push-routes";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { recordAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { createTestD1 } from "../test-d1";
import { PHONE_UA } from "../oauth/ciba-device";
import { PAIRINGS, PC_UA, verifyPushPairing } from "./pairing-helper";

const ORIGIN = "https://auth.example.com";
const PASSWORD = "PushTest-7d9Kpw9zL2";
const { db, sqlite } = createTestD1();
const env = {
  MFA_PUSH_COLOUR_CHECK: "on",
  DB: db,
  AUTH_SECRET: "push-test-secret-0123456789abcdef-0123456789",
  AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true",
  MIGRATION_TOKEN: "push-migration-token-0123456789abcdef-0123456789",
  ENABLE_ADMIN_BOOTSTRAP: "true",
  ADMIN_BOOTSTRAP_TOKEN: "push-bootstrap-token-0123456789abcdef-0123456789",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
} as unknown as Env;
const app = new Hono<{ Bindings: Env }>();
app.route("/", pushMfaRoutes);
const sessions = new Map<string, { cookie: string; token: string; userId: string }>();

async function callWorker(path: string, init: RequestInit = {}) {
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
}

async function signIn(username: string) {
  const response = await callWorker("/api/auth/sign-in/username", {
    method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json" },
    body: JSON.stringify({ username, password: PASSWORD }),
  });
  expect(response.status).toBe(200);
  const cookie = response.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
  const session = await createAuth(env).api.getSession({ headers: new Headers({ Cookie: cookie }) });
  expect(session?.session?.token).toBeTruthy();
  return { cookie, token: session!.session.token, userId: session!.user.id };
}

async function request(path: string, method = "GET", data?: unknown, user = "u1", bindings = env, userAgent = PHONE_UA) {
  const session = sessions.get(user)!;
  // Only a phone or tablet enrolls and approves (src/mfa/device-kind.ts).
  const headers = new Headers({ Origin: ORIGIN, Cookie: session.cookie, "User-Agent": userAgent });
  if (data !== undefined) headers.set("Content-Type", "application/json");
  return app.request(path, { method, headers, ...(data === undefined ? {} : { body: JSON.stringify(data) }) }, bindings);
}

let deviceId = "";
let pair: CryptoKeyPair;
let jwk: JsonWebKey;

beforeAll(async () => {
  expect((await callWorker("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await callWorker("/api/admin/bootstrap", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" },
    body: JSON.stringify({ email: "push-admin@example.com", name: "Push Admin", username: "pushadmin", password: PASSWORD }),
  })).status).toBe(201);
  for (const [key, username, email] of [["u1", "pushuser1", "u1@example.com"], ["u2", "pushuser2", "u2@example.com"]]) {
    await createAuth(env).api.createUser({ body: {
      email, name: username, password: PASSWORD, role: "user",
      data: { username, emailVerified: true },
    } });
    sessions.set(key, await signIn(username));
  }
  // The same person, signed in on the device that answers.
  sessions.set("phone", await signIn("pushuser1"));
  await ensurePushMfaSchema(env);
  for (const session of sessions.values()) {
    await db.prepare("INSERT INTO mfa_enroll_gates (session_token, user_id, password_at, second_at) VALUES (?, ?, ?, ?)")
      .bind(session.token, session.userId, Date.now(), Date.now()).run();
  }
  pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
});

async function createChallenge() {
  // More requests than one account may start in ten minutes (tests/mfa/approval-delivery.test.ts has that limit).
  sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'approval_request:%'").run();
  const response = await request("/mfa/push/challenges", "POST", {});
  expect(response.status).toBe(201);
  const created = await response.json() as { challengeId: string; number: number };
  const pending = await (await request("/mfa/push/challenges/pending", "GET", undefined, "phone")).json() as { challenges: Array<{ id: string; options: number[]; nonce: string }> };
  const challenge = pending.challenges.find((item) => item.id === created.challengeId)!;
  expect(JSON.stringify(challenge)).not.toContain("correct_number");
  expect(challenge.options).toContain(created.number);
  return { ...created, ...challenge };
}

async function signed(challenge: Awaited<ReturnType<typeof createChallenge>>, number: number | null, key = pair.privateKey) {
  const action = number === null ? "deny" : "approve";
  const message = `workpass:push:v1:${challenge.id}:${action}:${number ?? "deny"}:${challenge.nonce}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(message));
  return { deviceId, action, ...(number === null ? {} : { selectedNumber: number }), signature: base64url(new Uint8Array(signature)) };
}

describe("number matching push", () => {
  test("enrolls a public key and rejects duplicates", async () => {
    const pc = (path: string, body: unknown) => request(path, "POST", body, "u1", env, PC_UA);
    const phone = (path: string, body: unknown) => request(path, "POST", body, "phone");
    const register = async () => phone("/mfa/push/devices", { label: "Phone", publicKeyJwk: jwk, standalone: true, pairingId: await verifyPushPairing(pc, phone, pair) });
    const response = await register();
    expect(response.status).toBe(201);
    deviceId = ((await response.json()) as { device: { id: string } }).device.id;
    const duplicate = await verifyPushPairing(pc, phone, pair);
    expect((await phone("/mfa/push/devices", { label: "Phone", publicKeyJwk: jwk, standalone: true, pairingId: duplicate })).status).toBe(409);
    await pc(`${PAIRINGS}/${duplicate}/cancel`, {});
  });

  const answer = async (challenge: Awaited<ReturnType<typeof createChallenge>>, number: number | null, user = "phone", bindings = env) =>
    request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, number), user, bindings);
  const stateOf = (id: string) => (sqlite.query("SELECT status FROM mfa_push_challenges WHERE id = ?").get(id) as { status: string }).status;
  const proofOf = (user: string) => sqlite.query("SELECT methods FROM session_mfa_proofs WHERE session_token = ?").get(sessions.get(user)!.token);
  const owe = (user: string, expiresAt = "2999-01-01T00:00:00.000Z") => sqlite.query("INSERT OR REPLACE INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at) VALUES (?, ?, '[]', '/test', ?, ?)")
    .run(sessions.get(user)!.token, sessions.get(user)!.userId, new Date().toISOString(), expiresAt);
  const settle = (user: string) => sqlite.query("DELETE FROM session_step_up_requirements WHERE session_token = ?").run(sessions.get(user)!.token);

  test("a session let off the second factor cannot remove an approval device; one that showed it can", async () => {
    const { token, userId } = sessions.get("phone")!;
    sqlite.query("INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at) VALUES ('spare', ?, 'Spare', '{}', 'spare', 'x')").run(userId);
    sqlite.query("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('held', ?, 'key', 'x', 1, 'x')").run(userId);
    sqlite.query("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at) VALUES ('t', ?, 'd', 'Laptop', 'x', 'x', '2099-01-01')").run(userId);
    try {
      expect(await recordAdaptiveMfaExemption(env, token, userId, { reason: "trusted_device", sourceId: "t" })).toBeTrue();
      expect((await request("/mfa/push/devices/spare", "DELETE", undefined, "phone")).status).toBe(403);
      expect(sqlite.query("SELECT revoked_at FROM mfa_push_devices WHERE id = 'spare'").get()).toEqual({ revoked_at: null });
      expect(await recordSessionMfaProof(env, token, userId, "hotp")).toBeTrue();
      expect((await request("/mfa/push/devices/spare", "DELETE", undefined, "phone")).status).toBe(200);
    } finally {
      for (const table of ["mfa_hotp_tokens", "trusted_devices", "session_adaptive_mfa_exemptions", "session_mfa_proofs"]) sqlite.query(`DELETE FROM ${table}`).run();
      sqlite.query("DELETE FROM mfa_push_devices WHERE id = 'spare'").run();
    }
  });

  test("the session that asked can neither see nor answer its own request", async () => {
    owe("u1");
    const challenge = await createChallenge();
    const own = await (await request("/mfa/push/challenges/pending")).json() as { challenges: unknown[] };
    for (const number of [challenge.number, null]) expect((await answer(challenge, number, "u1")).status).toBe(403);
    // The same without an open step-up challenge.
    settle("u1");
    expect((await answer(challenge, challenge.number, "u1")).status).toBe(403);
    expect(stateOf(challenge.id)).toBe("pending");
    expect(proofOf("u1")).toBeNull();
    expect(own.challenges).toEqual([]);
  });

  test("a session that still owes a second factor cannot answer for another", async () => {
    const challenge = await createChallenge();
    for (const until of ["2999-01-01T00:00:00.000Z", "2000-01-01T00:00:00.000Z"]) {
      owe("phone", until);
      expect((await answer(challenge, challenge.number)).status).toBe(403);
    }
    // No challenge on record (never opened, or cleaned up), but a factor the session has not passed.
    settle("phone");
    const { token, userId } = sessions.get("phone")!;
    sqlite.query("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, counter, created_at) VALUES ('held', ?, 'Token', 'JBSWY3DPEHPK3PXP', 0, 'now')").run(userId);
    expect((await answer(challenge, challenge.number)).status).toBe(403);
    expect(stateOf(challenge.id)).toBe("pending");
    sqlite.query("INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, 'hotp')").run(token, userId, new Date().toISOString());
    expect(await (await answer(challenge, null)).json()).toEqual({ status: "denied" });
    sqlite.query("DELETE FROM mfa_hotp_tokens WHERE id = 'held'").run();
    sqlite.query("DELETE FROM session_mfa_proofs WHERE session_token = ?").run(token);
  });

  test("a second factor asked for while the answer is on its way still stops it", async () => {
    const challenge = await createChallenge();
    const late = { ...env, DB: new Proxy(db, { get(target, key) {
      if (key === "prepare") return (sql: string) => {
        if (sql.startsWith("UPDATE mfa_push_challenges SET status")) owe("phone");
        return target.prepare(sql);
      };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    } }) } as Env;
    expect((await answer(challenge, challenge.number, "phone", late)).status).toBe(409);
    expect(stateOf(challenge.id)).toBe("pending");
    expect(proofOf("u1")).toBeNull();
    settle("phone");
  });

  test("valid matching response records proof and satisfies step-up", async () => {
    const session = sessions.get("u1")!;
    await db.prepare("INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method) VALUES (?, ?, '[]', '/test', ?, ?, NULL, NULL)")
      .bind(session.token, session.userId, new Date().toISOString(), "2999-01-01T00:00:00.000Z").run();
    const challenge = await createChallenge();
    const response = await answer(challenge, challenge.number);
    expect(response.status).toBe(200);
    expect((await response.json() as { status: string }).status).toBe("approved");
    expect(sqlite.query("SELECT user_id, methods FROM session_mfa_proofs WHERE session_token = ?").get(session.token)).toEqual({ user_id: session.userId, methods: "push" });
    expect(sqlite.query("SELECT method FROM session_mfa_method_proofs WHERE session_token = ?").get(session.token)).toEqual({ method: "push" });
    expect((sqlite.query("SELECT satisfied_at FROM session_step_up_requirements WHERE session_token = ?").get(session.token) as { satisfied_at: string }).satisfied_at).toBeTruthy();
  });

  test("wrong number burns challenge; a retry cannot approve", async () => {
    const challenge = await createChallenge();
    const wrong = challenge.options.find((number) => number !== challenge.number)!;
    const denied = await answer(challenge, wrong);
    expect((await denied.json() as { status: string }).status).toBe("denied");
    expect((await answer(challenge, challenge.number)).status).toBe(409);
  });

  test("forged signature and cross-user responses fail", async () => {
    const challenge = await createChallenge();
    const forged = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    expect((await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number, forged.privateKey), "phone")).status).toBe(403);
    expect((await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number), "u2")).status).toBe(404);
  });
});
