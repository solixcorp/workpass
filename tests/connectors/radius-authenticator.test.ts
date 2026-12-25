/** The authenticator app at the RADIUS gateway, where its code is the only thing checked. */
import { beforeAll, beforeEach, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { Hono } from "hono";
import { symmetricEncrypt } from "better-auth/crypto";
import { createAuth } from "../../src/auth/config";
import { radiusAdminRoutes, radiusAuthRoutes } from "../../src/connectors/radius-gateway";
import type { Env } from "../../src/env";
import { authenticatorCodeValid } from "../../src/mfa/authenticator-code";
import { harness, hotp, PASSWORD } from "../security/hardening-harness";

const h = harness();
const SECRET = "0123456789abcdefghijklmnopqrstuv", SHARED = "radius-test-shared-secret-123", EMAIL = "vpn@harden.test";
const app = new Hono<{ Bindings: Env }>().route("/api/admin", radiusAdminRoutes).route("/", radiusAuthRoutes);
let userId = "", clientId = "";
const code = (offset = 0) => hotp(new TextEncoder().encode(SECRET), Math.floor(Date.now() / 30_000) + offset);
const wrong = async () => { const right = await Promise.all([-2, -1, 0, 1, 2].map(code)); let n = 0; while (right.includes(String(n).padStart(6, "0"))) n++; return String(n).padStart(6, "0"); };

async function send(body: string) {
  const timestamp = String(Math.floor(Date.now() / 1000)), nonce = crypto.randomUUID();
  const signature = createHmac("sha256", SHARED).update(`${timestamp}.${nonce}.${body}`).digest("hex");
  return app.request("/api/radius/authenticate", { method: "POST", body, headers: {
    "content-type": "application/json", "x-radius-nas": "vpn", "x-radius-timestamp": timestamp, "x-radius-nonce": nonce, "x-radius-signature": signature,
  } }, h.env);
}
const enter = async (passcode: string) => (await send(JSON.stringify({ username: EMAIL, passcode }))).status;

beforeAll(async () => {
  await h.setup();
  const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email: EMAIL, name: "V", password: PASSWORD, role: "user", data: { username: "vpn" } } });
  userId = ((await created.json()) as { user: { id: string } }).user.id;
  const { secretConfig } = await createAuth(h.env).$context;
  await h.db.prepare('INSERT INTO "twoFactor" (id, secret, "backupCodes", "userId", verified) VALUES (?, ?, ?, ?, 1)').bind("app", await symmetricEncrypt({ key: secretConfig, data: SECRET }), "x", userId).run();
  await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(userId).run();
  const client = await app.request(`${h.env.AUTH_BASE_URL}/api/admin/radius-clients`, {
    method: "POST", headers: { cookie: [...h.admin.jar].map(([k, v]) => `${k}=${v}`).join("; "), origin: h.env.AUTH_BASE_URL, "content-type": "application/json" },
    body: JSON.stringify({ name: "VPN", nasIdentifier: "vpn", sharedSecret: SHARED, allowedIps: [], allowedGroupIds: [] }),
  }, h.env);
  expect(client.status).toBe(201);
  clientId = ((await client.json()) as { id: string }).id;
});
beforeEach(async () => { await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); await h.db.prepare("DELETE FROM app_opening_totp_uses").run(); });

test("the app's code is accepted once, also with the password before it", async () => {
  const now = await code();
  expect(await enter(`password,${now}`)).toBe(200);
  expect(await enter(`password,${now}`)).toBe(401);
  expect(await enter(now)).toBe(401);
  expect(await enter(await code(1))).toBe(200);
});

test("a code already used beside a password, and one used twice at the same moment", async () => {
  const now = await code();
  expect(await authenticatorCodeValid(h.env, userId, now)).toBeTrue();
  expect(await enter(now)).toBe(401);
  const next = await code(1);
  expect((await Promise.all([enter(next), enter(next)])).sort()).toEqual([200, 401]);
});

test("ten wrong codes close it for this person; a right one before that starts the count again", async () => {
  const bad = await wrong();
  for (let i = 0; i < 9; i++) expect(await enter(bad)).toBe(401);
  expect(await enter(await code())).toBe(200);
  for (let i = 0; i < 10; i++) expect(await enter(bad)).toBe(401);
  expect(await enter(await code(1))).toBe(401);
});

test("a sign-in outside the allowed groups uses up neither the code nor a try", async () => {
  await h.db.prepare("UPDATE radius_clients SET allowed_group_ids = '[\"staff\"]' WHERE id = ?").bind(clientId).run();
  for (let i = 0; i < 12; i++) expect(await enter(await code())).toBe(401);
  await h.db.prepare("UPDATE radius_clients SET allowed_group_ids = '[]' WHERE id = ?").bind(clientId).run();
  expect(await enter(await code())).toBe(200);
});

test("a signed body that is no request is answered 400", async () => {
  for (const body of ["", "{", "null", "[]", "7", "{}", '{"username":"a"}', '{"username":1,"passcode":"1"}']) expect([body, (await send(body)).status]).toEqual([body, 400]);
});

test("an administrator's reset takes the approval devices too, and what waits for them", async () => {
  for (const [id, owner] of [["phone", userId], ["other", h.adminId()]] as const) {
    await h.db.prepare("INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at) VALUES (?, ?, 'Phone', '{}', ?, 'x')").bind(id, owner, id).run();
    await h.db.prepare("INSERT INTO mfa_push_challenges (id, user_id, session_token, correct_number, options_json, challenge_nonce, status, created_at, expires_at) VALUES (?, ?, 's', 1, '[]', 'n', 'pending', 'x', '2099-01-01')").bind(id, owner).run();
  }
  expect((await h.admin.call(`/api/admin/users/${userId}/mfa/reset`, { method: "POST", body: {} })).status).toBe(200);
  const left = async (sql: string) => (await h.db.prepare(sql).all<{ id: string }>()).results.map(({ id }) => id);
  expect(await left("SELECT id FROM mfa_push_devices WHERE revoked_at IS NULL")).toEqual(["other"]);
  expect(await left("SELECT id FROM mfa_push_challenges WHERE status = 'pending'")).toEqual(["other"]);
  expect(await enter(await code())).toBe(401);
  // A database from before approval devices existed can still be reset.
  await h.db.prepare("DROP TABLE mfa_push_challenges").run();
  await h.db.prepare("DROP TABLE mfa_push_devices").run();
  expect((await h.admin.call(`/api/admin/users/${userId}/mfa/reset`, { method: "POST", body: {} })).status).toBe(200);
});
