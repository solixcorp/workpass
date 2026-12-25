import { afterEach, describe, expect, spyOn, test } from "bun:test";
import type { Env } from "../../src/env";
import * as authConfig from "../../src/auth/config";
import { ensureApplicationTables } from "../../src/db/schema";
import { deviceFlowRoutes } from "../../src/oauth/device-routes";
import { cibaRoutes } from "../../src/oauth/ciba-routes";
import { createDeviceGrant, loadDeviceGrantByCode } from "../../src/oauth/device-flow";
import { cibaApprovalMessage, createCibaRequest, loadCibaRequest, sha256Hex } from "../../src/oauth/ciba";
import * as pushStore from "../../src/mfa/push-store";
import { createTestD1 } from "../test-d1";
import { addApprovalDevice, decoyOf, storedOptions, type TestDevice } from "./ciba-device";

let restoreSession: (() => void) | undefined;
const PHONE_AGENT = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1";
afterEach(() => { restoreSession?.(); restoreSession = undefined; });

async function fixture(kind: "device" | "ciba", proof = true) {
  const { db } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: "https://auth.example.test", ENABLE_DEVICE_FLOW: "true",
    ENABLE_CIBA: "true", MFA_REQUIRE: "everyone" } as unknown as Env;
  await ensureApplicationTables(env);
  await db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES ('app-cli-1', 'app-cli-1', 'CLI', 'oidc', 'cli-1', 1, 'test', '2026-01-01', '2026-01-01')").run();
  await db.prepare('CREATE TABLE "user" (id TEXT PRIMARY KEY, role TEXT, banned INTEGER)').run();
  await db.prepare('INSERT INTO "user" VALUES (\'u1\', \'user\', 0)').run();
  for (const table of ["oauthConsent", "oauthAccessToken", "oauthRefreshToken"]) {
    await db.prepare(`CREATE TABLE "${table}" (userId TEXT, clientId TEXT, createdAt INTEGER)`).run();
  }
  if (proof) await db.prepare(
    "INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, ?)",
  ).bind("session-token", "u1", new Date().toISOString(), "totp").run();
  // Stub authentication only; route parsing, policy/MFA checks, conditional
  // approval writes, and audit writes all run against the real in-memory store.
  const mock = spyOn(authConfig, "createAuth").mockReturnValue({ api: {
    async getSession() { return { user: { id: "u1", role: "user" }, session: { id: "sess-1", token: "session-token" } }; },
  } } as unknown as ReturnType<typeof authConfig.createAuth>);
  restoreSession = () => mock.mockRestore();
  let body: Record<string, string>;
  let state: () => Promise<{ status: string; userId: string | null; sessionId: string | null } | null>;
  let device: TestDevice | null = null;
  let id = "";
  let right = "";
  if (kind === "device") {
    const grant = await createDeviceGrant(env, "cli-1", ["openid"]);
    body = { user_code: grant.userCode };
    state = () => loadDeviceGrantByCode(env, grant.deviceCode);
  } else {
    const grant = await createCibaRequest(env, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    device = await addApprovalDevice(env, "u1");
    id = await sha256Hex(grant.authReqId);
    right = grant.verificationNumber;
    body = await device.approve(id, right);
    state = () => loadCibaRequest(env, grant.authReqId);
  }
  const call = (override: Record<string, string> = {}) => {
    const routes = kind === "device" ? deviceFlowRoutes : cibaRoutes;
    return routes.request(kind === "device" ? "/api/device/flow/approve" : "/api/ciba/decide", {
      method: "POST", headers: { "content-type": "application/json", origin: "https://auth.example.test", "User-Agent": PHONE_AGENT }, body: JSON.stringify({ ...body, ...override }),
    }, env);
  };
  return { env, body, call, state, device: device!, id, right };
}

for (const kind of ["device", "ciba"] as const) {
  describe(`${kind} approval route`, () => {
    test("approves an allowed user with session MFA, but cannot decide twice", async () => {
      const f = await fixture(kind);
      const response = await f.call();
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ status: "approved" });
      expect(await f.state()).toMatchObject({ status: "approved", userId: "u1", sessionId: "sess-1" });
      const again = await f.call();
      expect(again.status).toBe(409);
      expect(await again.json()).toMatchObject({ error: "invalid_request" });
      expect((await f.state())?.status).toBe("approved");
      const { results } = await f.env.DB.prepare("SELECT target_user_id AS userId, event_context AS context FROM audit_events WHERE event_type = 'app.access_granted'")
        .all<{ userId: string; context: string }>();
      expect(results).toHaveLength(1);
      expect(results[0]?.userId).toBe("u1");
      expect(JSON.parse(results[0]!.context)).toMatchObject({ appName: "CLI" });
    });

    test("rejects missing MFA without approving the grant", async () => {
      const f = await fixture(kind, false);
      const response = await f.call();
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ error: "access_denied", reason: "mfa_required" });
      expect(await f.state()).toMatchObject({ status: "pending", sessionId: null });
      expect(await f.env.DB.prepare("SELECT 1 FROM first_app_access").first()).toBeNull();
    });

    test("policy evaluation failure is clear and leaves approval retryable", async () => {
      const f = await fixture(kind);
      await f.env.DB.prepare("DROP TABLE app_access_policies").run();
      const response = await f.call();
      expect(response.status).toBe(503);
      const error = await response.json() as { error: string; error_description?: string };
      expect(error.error_description ?? error.error).toBe("Authorization policy unavailable");
      expect(await f.state()).toMatchObject({ status: "pending", sessionId: null });
      await ensureApplicationTables(f.env);
      expect((await f.call()).status).toBe(200);
      expect((await f.state())?.status).toBe("approved");
    });

    test("rejects unknown approval identifiers without changing a pending grant", async () => {
      const f = await fixture(kind);
      const response = await f.call(kind === "device" ? { user_code: "XXXX-XXXX" } : { request: "0".repeat(64) });
      expect(response.status).toBe(409);
      expect(await response.json()).toMatchObject({ error: "invalid_request" });
      expect((await f.state())?.status).toBe("pending");
    });

    if (kind === "ciba") test("a slip leaves the request open, a wrong number ends it", async () => {
      const f = await fixture(kind);
      const right = f.right;
      const options = await storedOptions(f.env, f.id);
      for (const number of ["", "4", "007", "05", ` ${right}`, `${right}\n`, "４７", ...["10", "47", "99"].filter((n) => !options.includes(n)).slice(0, 1)]) {
        const response = await f.call({ number, signature: await f.device.sign(cibaApprovalMessage(f.id, number)) });
        expect(response.status).toBe(400);
        expect(await response.text()).not.toContain(right);
      }
      expect((await f.call({ number: undefined as unknown as string })).status).toBe(400);
      expect((await f.state())?.status).toBe("pending");
      const wrong = await f.call(await f.device.approve(f.id, await decoyOf(f.env, f.id, right)));
      expect(wrong.status).toBe(200);
      expect(await wrong.json()).toEqual({ status: "denied", reason: "wrong_number" });
      expect((await f.state())?.status).toBe("denied");
      expect((await f.call()).status).toBe(409);
      const logged = await f.env.DB.prepare("SELECT event_type, outcome FROM audit_events WHERE event_type LIKE 'authentication.ciba.%' ORDER BY rowid LIMIT 1").first();
      expect(logged).toEqual({ event_type: "authentication.ciba.wrong_number", outcome: "failure" });
    });

    if (kind === "ciba") test("the approving device is recorded and its last use moves", async () => {
      const f = await fixture(kind);
      expect((await f.call()).status).toBe(200);
      expect(await f.env.DB.prepare("SELECT approved_device_id FROM oauth_ciba_requests WHERE auth_req_id_hash = ?").bind(f.id).first("approved_device_id")).toBe(f.device.id);
      expect(await f.env.DB.prepare("SELECT last_used_at FROM mfa_push_devices WHERE id = ?").bind(f.device.id).first("last_used_at")).not.toBeNull();
    });

    if (kind === "ciba") test("without this user's approval device, nothing it posts approves or ends the request", async () => {
      const f = await fixture(kind);
      const refused = async (override: Record<string, string | undefined>, reason: string) => {
        const response = await f.call(override as Record<string, string>);
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual({ error: "access_denied", reason });
        expect(await f.state()).toMatchObject({ status: "pending", sessionId: null });
      };
      // No device, no signature, or the device of someone else.
      await refused({ deviceId: undefined, signature: undefined }, "approval_device_required");
      await refused({ deviceId: "unknown-device" }, "approval_device_required");
      const foreign = await addApprovalDevice(f.env, "u2");
      await refused(await foreign.approve(f.id, f.right), "approval_device_required");
      // A decoy without the device does not end it either.
      await refused({ number: await decoyOf(f.env, f.id, f.right), deviceId: undefined }, "approval_device_required");
      // Signatures that are not of exactly this answer.
      await refused({ signature: undefined }, "invalid_device_signature");
      await refused({ signature: "not-base64!" }, "invalid_device_signature");
      await refused({ signature: f.body.signature!.slice(0, -2) + (f.body.signature!.endsWith("AA") ? "AB" : "AA") }, "invalid_device_signature");
      await refused({ signature: await foreign.sign(cibaApprovalMessage(f.id, f.right)) }, "invalid_device_signature");
      await refused({ signature: await f.device.sign(cibaApprovalMessage("0".repeat(64), f.right)) }, "invalid_device_signature");
      const decoy = await decoyOf(f.env, f.id, f.right);
      await refused({ signature: await f.device.sign(cibaApprovalMessage(f.id, decoy)) }, "invalid_device_signature");
      await refused({ signature: await f.device.sign(`workpass:ciba:v1:${f.id}:deny:${f.right}`) }, "invalid_device_signature");
      // The sign-in push answer's format does not stand for it.
      await refused({ signature: await f.device.sign(`workpass:push:v1:${f.id}:approve:${f.right}:nonce`) }, "invalid_device_signature");
      // A revoked device.
      await f.device.revoke();
      await refused({}, "approval_device_required");
      expect(await f.env.DB.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type LIKE 'authentication.ciba.%'").first("n")).toBe(0);
    });

    if (kind === "ciba") test("a signature is good for its own request only, and only once", async () => {
      const f = await fixture(kind);
      const other = await createCibaRequest(f.env, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
      const otherId = await sha256Hex(other.authReqId);
      // This request's signature, posted for the other one (with the other's number, or this one's if it is offered there).
      const replayed = await f.call({ request: otherId, number: other.verificationNumber });
      expect(replayed.status).toBe(403);
      expect(await loadCibaRequest(f.env, other.authReqId)).toMatchObject({ status: "pending" });
      expect((await f.call()).status).toBe(200);
      expect((await f.call()).status).toBe(409);
      expect((await f.state())?.status).toBe("approved");
    });

    if (kind === "ciba") test("a session that still owes a second factor cannot approve, even with the device", async () => {
      const f = await fixture(kind);
      await f.env.DB.prepare(`INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at)
        VALUES ('session-token', 'u1', '["new_device"]', '/login', ?, ?)`).bind(new Date().toISOString(), new Date(Date.now() + 600_000).toISOString()).run();
      const response = await f.call();
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ error: "access_denied" });
      expect(await f.state()).toMatchObject({ status: "pending", sessionId: null });
      // Turning it down protects the person, so it stays open to them.
      const denied = await f.call({ decision: "deny", number: undefined, deviceId: undefined, signature: undefined } as unknown as Record<string, string>);
      expect(await denied.json()).toEqual({ status: "denied" });
    });

    if (kind === "ciba") test("a device revoked after its signature was checked does not approve", async () => {
      const f = await fixture(kind);
      const real = pushStore.verifyDeviceSignature;
      const spy = spyOn(pushStore, "verifyDeviceSignature").mockImplementation(async (...args) => {
        const proof = await real(...args);
        await f.device.revoke();
        return proof;
      });
      try {
        const response = await f.call();
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual({ error: "access_denied", reason: "approval_device_required" });
      } finally {
        spy.mockRestore();
      }
      expect(await f.state()).toMatchObject({ status: "pending", sessionId: null });
    });

    if (kind === "ciba") test("any session of the person may turn a request down without a device", async () => {
      const f = await fixture(kind);
      await f.device.revoke();
      const response = await f.call({ decision: "deny", number: undefined, deviceId: undefined, signature: undefined } as unknown as Record<string, string>);
      expect(await response.json()).toEqual({ status: "denied" });
      expect((await f.state())?.status).toBe("denied");
    });

    if (kind === "ciba") test("rejects another user's request", async () => {
      const f = await fixture(kind);
      const other = await createCibaRequest(f.env, { clientId: "cli-1", userId: "u2", scopes: ["openid"], bindingMessage: "" });
      const otherId = await sha256Hex(other.authReqId);
      const response = await f.call(await f.device.approve(otherId, other.verificationNumber));
      expect(response.status).toBe(409);
      expect(await response.json()).toMatchObject({ error: "invalid_request" });
      expect(await loadCibaRequest(f.env, other.authReqId)).toMatchObject({ status: "pending", userId: "u2", sessionId: null });
      expect((await f.state())?.status).toBe("pending");
    });
  });
}
