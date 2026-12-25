/**
 * `login` policy bindings, reputation and the per-account throttle on the
 * sign-in paths that production actually serves: OPAQUE auth/finish and
 * passkey verify-authentication. Also the OPAQUE registration guards
 * (exact Origin, fresh proof from the acting session).
 *
 * `bun test tests/auth/login-policy-gates.test.ts`
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { getOpaqueConfig, KE2, OpaqueClient, OpaqueID, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import type { AuthInstance } from "../../src/auth/config";
import { createTestD1 } from "../test-d1";
import { handleFingerprintRiskLogin } from "../../src/security/risk-auth-middleware";
import { accountReputationKey, reputationScore } from "../../src/policies/reputation";
import { PASSWORD_TRY_LIMIT, passwordTryKey } from "../../src/auth/opaque-routes";
import { LOGIN_SURFACE_REF } from "../../src/policies/password-entry";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Gate-password-7d9Kpw9zL2";
const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
const wire = (a: number[]) => btoa(String.fromCharCode(...a)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unwire = (s: string) => Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

describe("sign-in gates on OPAQUE and passkey", () => {
  const { db } = createTestD1();
  const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(5)));
  const env = {
    DB: db, AUTH_SECRET: "login-gates-secret-0123456789abcdef-012345", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: key, OPAQUE_MASTER_KEY: key,
    REPUTATION_EXPIRY_HOURS: "72",
  } as unknown as Env;
  const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  let cookie = "";
  let userId = "";
  const email = "gate@login.test";

  async function call(path: string, body: unknown = {}, headers: Record<string, string> = {}) {
    return await mod.fetch(new Request(ORIGIN + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN, Cookie: cookie, ...headers },
      body: JSON.stringify(body),
    }), env, execution);
  }
  const cookieOf = (r: Response) => r.headers.getSetCookie().map((v) => v.split(";")[0]).join("; ");

  async function register(headers: Record<string, string> = {}) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const request = await client.registerInit(PASSWORD); if (request instanceof Error) throw request;
    const start = await call("/api/opaque/register/start", { registrationRequest: wire(request.serialize()) }, headers);
    if (start.status !== 200) return { start, finish: null };
    const s = await start.json() as any;
    const done = await client.registerFinish(RegistrationResponse.deserialize(config, unwire(s.registrationResponse)), s.serverIdentity, s.credentialIdentifier);
    if (done instanceof Error) throw done;
    const finish = await call("/api/opaque/register/finish", { record: wire(done.record.serialize()) }, headers);
    return { start, finish };
  }

  /** A full OPAQUE login; `garbage` sends an invalid KE3, which is what a wrong password amounts to. */
  async function opaqueLogin(ip: string, options: { identity?: string; garbage?: boolean } = {}) {
    const identity = options.identity ?? email;
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD); if (ke1 instanceof Error) throw ke1;
    const headers = { "cf-connecting-ip": ip };
    const start = await call("/api/opaque/auth/start", { username: identity, ke1: wire(ke1.serialize()) }, { ...headers, Cookie: "" });
    expect(start.status).toBe(200);
    const s = await start.json() as any;
    let ke3 = "AAAA";
    if (!options.garbage) {
      const done = await client.authFinish(KE2.deserialize(config, unwire(s.ke2)), s.serverIdentity, s.credentialIdentifier);
      if (done instanceof Error) throw done;
      ke3 = wire(done.ke3.serialize());
    }
    return await call("/api/opaque/auth/finish", { username: identity, ke3, transcriptId: s.transcriptId }, { ...headers, Cookie: "" });
  }

  async function bindLoginPolicy(type: string, policyConfig: unknown): Promise<() => Promise<void>> {
    const policyId = crypto.randomUUID();
    const bindingId = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO policies (id, name, type, config, enabled, execution_logging, created_by, created_at)
       VALUES (?, ?, ?, ?, 1, 0, 'admin', ?)`,
    ).bind(policyId, `gate-${policyId}`, type, JSON.stringify(policyConfig), new Date().toISOString()).run();
    await db.prepare(
      `INSERT INTO policy_bindings (id, target, target_ref, policy_id, bind_user_id, bind_group_id, order_index, mode, negate,
         failure_result, enabled, created_by, created_at)
       VALUES (?, 'login', ?, ?, NULL, NULL, 0, 'all', 0, 'fail', 1, 'admin', ?)`,
    ).bind(bindingId, LOGIN_SURFACE_REF, policyId, new Date().toISOString()).run();
    return async () => {
      await db.prepare("DELETE FROM policy_bindings WHERE id = ?").bind(bindingId).run();
      await db.prepare("DELETE FROM policies WHERE id = ?").bind(policyId).run();
    };
  }

  beforeAll(async () => {
    const migrate = await mod.fetch(new Request(`${ORIGIN}/_internal/migrate`, { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}`, Origin: ORIGIN } }), env, execution);
    expect(migrate.status).toBe(200);
    const boot = await mod.fetch(new Request(`${ORIGIN}/api/admin/bootstrap`, {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" },
      body: JSON.stringify({ email, username: "gateadmin", name: "Gate", password: PASSWORD }),
    }), env, execution);
    expect(boot.status).toBe(201);
    userId = ((await boot.json()) as any).user.id;
    const login = await call("/api/auth/sign-in/username", { username: "gateadmin", password: PASSWORD });
    expect(login.status).toBe(200);
    cookie = cookieOf(login);
  });

  test("OPAQUE registration needs the exact origin and a fresh proof from this session", async () => {
    expect((await register({ Origin: "https://evil.example" })).start.status).toBe(403);

    // A session whose password sign-in is older than the reverification window is not enough.
    await db.prepare("UPDATE login_history SET occurred_at = ? WHERE user_id = ?")
      .bind(new Date(Date.now() - 60 * 60_000).toISOString(), userId).run();
    const stale = await register();
    expect(stale.start.status).toBe(403);
    expect(((await stale.start.json()) as any).code).toBe("reauthentication_required");

    // A second factor (here: a passkey) verified on this very session just now is.
    const token = decodeURIComponent(cookie.split("=")[1]!.split(";")[0]!).split(".")[0]!;
    await db.prepare("INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, 'passkey')")
      .bind(token, userId, new Date().toISOString()).run();
    const fresh = await register();
    expect(fresh.start.status).toBe(200);
    expect(fresh.finish!.status).toBe(201);

    // With a record in place this endpoint never replaces it.
    expect((await register()).start.status).toBe(403);
  });

  test("a denying login binding blocks an OPAQUE sign-in with the uniform error", async () => {
    expect((await opaqueLogin("198.51.100.10")).status).toBe(200);
    const unbind = await bindLoginPolicy("expression", { expression: "return 1 == 2" });
    const denied = await opaqueLogin("198.51.100.10");
    expect(denied.status).toBe(403);
    expect(denied.headers.getSetCookie()).toEqual([]);
    expect(JSON.stringify(await denied.json())).not.toContain("1 == 2");
    await unbind();
    expect((await opaqueLogin("198.51.100.10")).status).toBe(200);
  });

  test("OPAQUE failures move reputation for (account, IP) only; other sources still sign in", async () => {
    for (let i = 0; i < 3; i += 1) expect((await opaqueLogin("198.51.100.20", { garbage: true })).status).toBe(401);
    expect(await reputationScore(env, "ip", "198.51.100.20")).toBe(-3);
    expect(await reputationScore(env, "username", accountReputationKey(userId, "198.51.100.20"))).toBe(-3);
    // The raw identifier never becomes a ledger key.
    expect(await reputationScore(env, "username", email)).toBeNull();

    const unbind = await bindLoginPolicy("reputation", { check: "username", threshold: -3 });
    expect((await opaqueLogin("198.51.100.20")).status).toBe(403);
    // The attacker's address poisoned only its own view of the account.
    expect((await opaqueLogin("198.51.100.21")).status).toBe(200);
    await unbind();

    // Failures on an entry that is already negative do not push its expiry out.
    const before = await db.prepare("SELECT updated_at FROM reputation_scores WHERE kind = 'username' AND identifier = ?")
      .bind(accountReputationKey(userId, "198.51.100.20")).first<{ updated_at: string }>();
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect((await opaqueLogin("198.51.100.20", { garbage: true })).status).toBe(401);
    const after = await db.prepare("SELECT updated_at FROM reputation_scores WHERE kind = 'username' AND identifier = ?")
      .bind(accountReputationKey(userId, "198.51.100.20")).first<{ updated_at: string }>();
    expect(after!.updated_at).toBe(before!.updated_at);
  });

  test("password tries are counted where they are answered; past the limit the authenticator app is asked for, known or not", async () => {
    const start = async (ip: string, identity: string) => {
      const ke1 = await new OpaqueClient(config, ScryptMemHardFn).authInit(PASSWORD); if (ke1 instanceof Error) throw ke1;
      return await call("/api/opaque/auth/start", { username: identity, ke1: wire(ke1.serialize()) }, { "cf-connecting-ip": ip, Cookie: "" });
    };
    // A client that sees the password is wrong never comes to finish, and neither does an attacker.
    expect((await opaqueLogin("203.0.113.200")).status).toBe(200);
    for (const identity of [email, "nobody@login.test"]) {
      // Spread over addresses: the per-IP bucket alone would never trip.
      for (let i = 0; i < PASSWORD_TRY_LIMIT; i += 1) expect((await start(`203.0.113.${i + 1}`, identity)).status).toBe(200);
    }
    const [known, unknown] = [await start("203.0.113.201", email), await start("203.0.113.201", "nobody@login.test")];
    expect([known.status, unknown.status]).toEqual([403, 403]);
    const body = await known.json() as any;
    expect(body.code).toBe("authenticator_required");
    expect(await unknown.json() as any).toEqual(body);

    const notices = await db.prepare("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ? AND kind = 'security_login_failures'")
      .bind(userId).first<{ n: number }>();
    expect(notices!.n).toBe(1);

    // When the window has passed the password works again and clears the count.
    const key = await passwordTryKey(env, email);
    await db.prepare("UPDATE fingerprint_lookup_limits SET window_start = 0 WHERE budget_key = ?").bind(key).run();
    expect((await opaqueLogin("203.0.113.202")).status).toBe(200);
    expect(await db.prepare("SELECT 1 AS n FROM fingerprint_lookup_limits WHERE budget_key = ?").bind(key).first()).toBeNull();
  });

  test("a denying login binding revokes a passkey sign-in's new session", async () => {
    // A real session, handed back the way better-auth's passkey endpoint would.
    const login = await call("/api/auth/sign-in/username", { username: "gateadmin", password: PASSWORD }, { Cookie: "" });
    expect(login.status).toBe(200);
    const setCookie = login.headers.getSetCookie().find((value) => value.includes("session_token"))!;
    const token = decodeURIComponent(setCookie.split(";")[0]!.split("=")[1]!).split(".")[0]!;
    const auth = {
      handler: async () => new Response(JSON.stringify({ session: { token }, user: { id: userId } }), {
        status: 200, headers: { "Content-Type": "application/json", "Set-Cookie": setCookie },
      }),
    } as unknown as AuthInstance;
    const passkey = () => handleFingerprintRiskLogin(new Request(`${ORIGIN}/api/auth/passkey/verify-authentication`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN, "cf-connecting-ip": "198.51.100.30" },
      body: JSON.stringify({ response: {} }),
    }), env, auth, "authentication.passkey.login");

    const unbind = await bindLoginPolicy("expression", { expression: "return 1 == 2" });
    const denied = await passkey();
    expect(denied.status).toBe(403);
    expect(await db.prepare('SELECT 1 AS n FROM "session" WHERE token = ?').bind(token).first()).toBeNull();
    await unbind();

    // Without the binding a passkey sign-in goes through and counts as a success for this source.
    const second = await call("/api/auth/sign-in/username", { username: "gateadmin", password: PASSWORD }, { Cookie: "" });
    const secondCookie = second.headers.getSetCookie().find((value) => value.includes("session_token"))!;
    const secondToken = decodeURIComponent(secondCookie.split(";")[0]!.split("=")[1]!).split(".")[0]!;
    const allowed = await handleFingerprintRiskLogin(new Request(`${ORIGIN}/api/auth/passkey/verify-authentication`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN, "cf-connecting-ip": "198.51.100.30" },
      body: JSON.stringify({ response: {} }),
    }), env, {
      handler: async () => new Response(JSON.stringify({ session: { token: secondToken }, user: { id: userId } }), {
        status: 200, headers: { "Content-Type": "application/json", "Set-Cookie": secondCookie },
      }),
    } as unknown as AuthInstance, "authentication.passkey.login");
    expect(allowed.status).toBe(200);
    expect(await db.prepare('SELECT 1 AS n FROM "session" WHERE token = ?').bind(secondToken).first()).not.toBeNull();
    expect(await reputationScore(env, "username", accountReputationKey(userId, "198.51.100.30"))).toBe(1);
  });
});
