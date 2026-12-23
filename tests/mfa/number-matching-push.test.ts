import { beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import worker from "../../src/index";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import { ensurePushMfaSchema } from "../../src/mfa/push-schema";
import { base64url } from "../../src/mfa/push-store";
import { pushMfaRoutes } from "../../src/mfa/push-routes";
import { createTestD1 } from "../test-d1";

const ORIGIN = "https://auth.example.com";
const PASSWORD = "PushTest-7d9Kpw9zL2";
const { db, sqlite } = createTestD1();
const env = {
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

async function request(path: string, method = "GET", data?: unknown, user = "u1") {
  const session = sessions.get(user)!;
  const headers = new Headers({ Origin: ORIGIN, Cookie: session.cookie });
  if (data !== undefined) headers.set("Content-Type", "application/json");
  return app.request(path, { method, headers, ...(data === undefined ? {} : { body: JSON.stringify(data) }) }, env);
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
  await ensurePushMfaSchema(env);
  for (const session of sessions.values()) {
    await db.prepare("INSERT INTO mfa_enroll_gates (session_token, user_id, password_at, second_at) VALUES (?, ?, ?, ?)")
      .bind(session.token, session.userId, Date.now(), Date.now()).run();
  }
  pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
});

async function createChallenge() {
  const response = await request("/mfa/push/challenges", "POST", {});
  expect(response.status).toBe(201);
  const created = await response.json() as { challengeId: string; number: number };
  const pending = await (await request("/mfa/push/challenges/pending")).json() as { challenges: Array<{ id: string; options: number[]; nonce: string }> };
  const challenge = pending.challenges.find((item) => item.id === created.challengeId)!;
  expect(JSON.stringify(challenge)).not.toContain("correct_number");
  expect(challenge.options).toContain(created.number);
  return { ...created, ...challenge };
}

async function signed(challenge: Awaited<ReturnType<typeof createChallenge>>, number: number, key = pair.privateKey) {
  const message = `workpass:push:v1:${challenge.id}:approve:${number}:${challenge.nonce}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(message));
  return { deviceId, action: "approve", selectedNumber: number, signature: base64url(new Uint8Array(signature)) };
}

describe("number matching push", () => {
  test("enrolls a public key and rejects duplicates", async () => {
    const response = await request("/mfa/push/devices", "POST", { label: "Phone", publicKeyJwk: jwk });
    expect(response.status).toBe(201);
    deviceId = ((await response.json()) as { device: { id: string } }).device.id;
    expect((await request("/mfa/push/devices", "POST", { label: "Phone", publicKeyJwk: jwk })).status).toBe(409);
  });

  test("valid matching response records proof and satisfies step-up", async () => {
    const session = sessions.get("u1")!;
    await db.prepare("INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method) VALUES (?, ?, '[]', '/test', ?, ?, NULL, NULL)")
      .bind(session.token, session.userId, new Date().toISOString(), "2999-01-01T00:00:00.000Z").run();
    const challenge = await createChallenge();
    const response = await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number));
    expect(response.status).toBe(200);
    expect((await response.json() as { status: string }).status).toBe("approved");
    expect(sqlite.query("SELECT user_id FROM session_mfa_proofs WHERE session_token = ?").get(session.token)).toEqual({ user_id: session.userId });
    expect((sqlite.query("SELECT satisfied_at FROM session_step_up_requirements WHERE session_token = ?").get(session.token) as { satisfied_at: string }).satisfied_at).toBeTruthy();
  });

  test("wrong number burns challenge; a retry cannot approve", async () => {
    const challenge = await createChallenge();
    const wrong = challenge.options.find((number) => number !== challenge.number)!;
    const denied = await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, wrong));
    expect((await denied.json() as { status: string }).status).toBe("denied");
    expect((await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number))).status).toBe(409);
  });

  test("forged signature and cross-user responses fail", async () => {
    const challenge = await createChallenge();
    const forged = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    expect((await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number, forged.privateKey))).status).toBe(403);
    expect((await request(`/mfa/push/challenges/${challenge.id}/respond`, "POST", await signed(challenge, challenge.number), "u2")).status).toBe(404);
  });
});
