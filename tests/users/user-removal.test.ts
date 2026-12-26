import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { eraseUser, OWNED } from "../../src/users/removal";
import { scimAccountsStillOn } from "../../src/scim/executor";
import { createScimOperation } from "../../src/scim/operations";

const origin = "http://127.0.0.1:8787";
const password = "Removal-7d9Kpw9zL2xQ";

describe("removing a user", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "removal-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: origin,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let adminId = "";
  let token = "";

  async function call(method: string, path: string, body?: unknown, extra: Record<string, string> = {}) {
    const headers = new Headers({ Origin: origin, "Content-Type": "application/json", ...extra });
    if (jar.size) headers.set("Cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const response = await mod.fetch(new Request(`${origin}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }), env,
      { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (i > 0) jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
    return response;
  }
  const ask = (id: string) => call("POST", `/api/admin/users/${id}/removal`, {});
  const remove = (id: string) => call("DELETE", `/api/admin/users/${id}`);
  async function person(name: string) {
    const created = await call("POST", "/api/auth/admin/create-user", { email: `${name}@removal.test`, name, password });
    expect(created.status).toBe(200);
    return ((await created.json()) as { user: { id: string } }).user.id;
  }
  const exists = async (id: string) => Boolean(await db.prepare('SELECT id FROM "user" WHERE id = ?').bind(id).first());
  /** The second check, the way each kind of account records it. */
  async function prove(mode: string) {
    await new Promise((done) => setTimeout(done, 2));
    if (mode === "existing") await recordSessionMfaProof(env, token, adminId, "totp");
    else await db.prepare(`INSERT INTO mfa_enroll_gates (session_token, user_id, second_at) VALUES (?, ?, ?)
      ON CONFLICT(session_token) DO UPDATE SET second_at = excluded.second_at`).bind(token, adminId, Date.now()).run();
  }
  async function askAndProve(id: string) {
    const asked = await ask(id);
    expect(asked.status).toBe(200);
    await prove(((await asked.json()) as { mode: string }).mode);
  }

  beforeAll(async () => {
    expect((await call("POST", "/_internal/migrate", {}, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
    const response = await call("POST", "/api/admin/bootstrap", { email: "admin@removal.test", name: "Admin", username: "removeadmin", password }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` });
    adminId = ((await response.json()) as { user: { id: string } }).user.id;
    expect((await call("POST", "/api/auth/sign-in/username", { username: "removeadmin", password })).status).toBe(200);
    token = (await db.prepare('SELECT token FROM "session" WHERE "userId" = ?').bind(adminId).first<{ token: string }>())!.token;
  });

  test("an administrator cannot remove themselves", async () => {
    const response = await ask(adminId);
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({ error: "자기 자신은 삭제할 수 없어요." });
  });

  test("nothing is removed without a second check made after asking", async () => {
    const id = await person("waits");
    expect((await remove(id)).status).toBe(403);
    // A check from before the asking does not count.
    await prove("existing");
    await prove("email");
    await new Promise((done) => setTimeout(done, 2));
    expect((await ask(id)).status).toBe(200);
    const response = await remove(id);
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ code: "verification_required" });
    expect(await exists(id)).toBeTrue();
  });

  test("the user and what is theirs go, the trail and their applications stay", async () => {
    const id = await person("gone");
    const other = await person("stays");
    const now = new Date().toISOString();
    await db.prepare("INSERT INTO login_history (id, user_id, occurred_at, method) VALUES ('h1', ?, ?, 'password')").bind(id, now).run().catch(() => undefined);
    await db.prepare("INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES ('g', ?, ?, ?)").bind(id, adminId, now).run();
    await db.prepare("INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt) VALUES ('v1', 'code', ?, ?, ?, ?)")
      .bind(JSON.stringify({ userId: id }), now, now, now).run();
    await db.prepare(`INSERT INTO "oauthClient" (id, clientId, redirectUris, userId) VALUES ('c1', 'theirs', '[]', ?)`).bind(id).run();
    await askAndProve(id);
    // The asking was for this user alone.
    expect((await remove(other)).status).toBe(403);
    const response = await remove(id);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ removed: true, appsNotTold: [] });
    expect(await exists(id)).toBeFalse();
    for (const [table, column] of OWNED) {
      const present = await db.prepare("SELECT 1 AS n FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).first();
      if (present) expect([table, (await db.prepare(`SELECT COUNT(*) AS n FROM "${table}" WHERE "${column}" = ?`).bind(id).first<{ n: number }>())!.n]).toEqual([table, 0]);
    }
    expect(await db.prepare("SELECT id FROM verification WHERE id = 'v1'").first()).toBeNull();
    expect((await db.prepare(`SELECT userId FROM "oauthClient" WHERE id = 'c1'`).first<{ userId: string }>())!.userId).toBe(adminId);
    const trail = await db.prepare("SELECT event_context AS context FROM audit_events WHERE event_type = 'identity.user.remove.success_or_failure' AND outcome = 'success' AND target_user_id = ?")
      .bind(id).first<{ context: string }>();
    expect(JSON.parse(trail!.context)).toMatchObject({ email: "gone@removal.test", name: "gone" });
    // The same check does not remove a second user.
    expect((await remove(other)).status).toBe(403);
    expect(await exists(other)).toBeTrue();
  });

  test("every table that names a user is either emptied of theirs or kept on purpose", async () => {
    const kept = new Set(["audit_events", "access_certification_items", "access_certification_campaigns", "pam_issued_grants",
      "request_binding_requesters", "request_rule_reviewers", "iga_stage_decisions", "fingerprint_event_claims", "policy_bindings",
      "self_service_registrations", "oauthClient", "profile_username_reservations"]);
    const listed = new Set(OWNED.map(([table, column]) => `${table}.${column}`));
    const { results } = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all<{ name: string }>();
    const missed: string[] = [];
    for (const { name } of results) {
      const columns = (await db.prepare(`PRAGMA table_info("${name}")`).all<{ name: string }>()).results.map((column) => column.name);
      for (const column of columns) {
        if (/^(userId|user_id|owner_user_id|requester_user_id)$/.test(column) && !listed.has(`${name}.${column}`) && !kept.has(name)) missed.push(`${name}.${column}`);
      }
    }
    for (const [table, column] of OWNED) {
      const columns = (await db.prepare(`PRAGMA table_info("${table}")`).all<{ name: string }>()).results.map((entry) => entry.name);
      if (columns.length) expect([table, columns.includes(column)]).toEqual([table, true]);
    }
    expect(missed).toEqual([]);
  });

  test("an account keeps an administrator", async () => {
    const id = await person("owner");
    const now = new Date().toISOString();
    await db.prepare("INSERT INTO accounts (id, name, created_by, created_at, updated_at) VALUES ('acc', '운영', ?, ?, ?)").bind(adminId, now, now).run();
    await db.prepare("INSERT INTO account_members (account_id, user_id, role, granted_by, granted_at) VALUES ('acc', ?, 'admin', ?, ?)").bind(id, adminId, now).run();
    const response = await ask(id);
    expect(response.status).toBe(409);
    expect(((await response.json()) as { error: string }).error).toContain("운영");
    expect(await exists(id)).toBeTrue();
  });

  test("an account that signs in with a passkey proves itself with it", async () => {
    await db.prepare(`INSERT INTO passkey (id, publicKey, userId, credentialID, counter, deviceType, backedUp, createdAt)
      VALUES ('pk', 'key', ?, 'cred', 0, 'singleDevice', 0, ?)`).bind(adminId, new Date().toISOString()).run();
    const id = await person("second");
    const asked = await ask(id);
    const view = (await asked.json()) as { mode: string; ui: { methods: Array<{ key: string }> } };
    expect(view.mode).toBe("existing");
    expect(view.ui.methods.map((method) => method.key)).toContain("passkey");
    await prove("existing");
    expect((await remove(id)).status).toBe(200);
  });

  test("a user with an account still on in a connected app stays until it is switched off", async () => {
    const id = await person("connected");
    const shared = { ...env, ENABLE_SCIM_PROVISIONING: "true", SCIM_TARGET_ID: "crm", SCIM_BASE_URL: "https://scim.invalid/v2", SCIM_BEARER_TOKEN: "t" };
    Object.assign(env, shared);
    await db.prepare("INSERT INTO scim_user_mappings (target_id, user_id, external_user_id, created_at) VALUES ('crm', ?, 'ext', ?)").bind(id, new Date().toISOString()).run();
    const real = globalThis.fetch;
    let remote = 503;
    globalThis.fetch = (async () => new Response(remote === 200 ? "{}" : "down", { status: remote })) as unknown as typeof fetch;
    try {
      await askAndProve(id);
      expect((await remove(id)).status).toBe(409);
      expect(await exists(id)).toBeTrue();
      // Its outcome is unknown until an administrator looks: the account is not taken to be off.
      await db.prepare("UPDATE scim_operations SET status = 'failed' WHERE user_id = ?").bind(id).run();
      remote = 200;
      await askAndProve(id);
      expect((await remove(id)).status).toBe(200);
      expect(await exists(id)).toBeFalse();
    } finally {
      globalThis.fetch = real;
      env.ENABLE_SCIM_PROVISIONING = "false";
    }
  });

  test("an unresolved SCIM create on a target in use blocks removal before there is a mapping", async () => {
    const id = await person("provisioning");
    const now = new Date().toISOString();
    await db.prepare(`INSERT INTO app_provisioning_targets (slug, base_url, sealed_token, enabled, created_at, updated_at)
      VALUES ('crm-app', 'https://scim.invalid/v2', 'fixture', 1, ?, ?)`).bind(now, now).run();
    const op = await createScimOperation(env, { targetId: "app:crm-app", userId: id, operation: "create" });
    expect(op).not.toBeNull();
    try {
      await askAndProve(id);
      for (const status of ["pending", "in_progress", "outcome_unknown"]) {
        await db.prepare("UPDATE scim_operations SET status = ? WHERE id = ?").bind(status, op).run();
        const response = await remove(id);
        expect(response.status).toBe(409);
        expect(await response.json()).toMatchObject({ error: expect.stringContaining("계정 생성 또는 비활성화가 끝나지 않아 삭제하지 않았어요.") });
        expect(await exists(id)).toBeTrue();
        expect(await db.prepare("SELECT status FROM scim_operations WHERE id = ?").bind(op).first("status")).toBe(status);
      }
      await db.prepare("UPDATE app_provisioning_targets SET enabled = 0 WHERE slug = 'crm-app'").run();
      expect((await remove(id)).status).toBe(200);
      expect(await exists(id)).toBeFalse();
    } finally {
      await db.prepare("DELETE FROM app_provisioning_targets WHERE slug = 'crm-app'").run();
    }
  });

  test("removal rechecks provisioning in the deletion transaction", async () => {
    const id = await person("provisioning-race");
    const shared = { ...env, ENABLE_SCIM_PROVISIONING: "true", SCIM_TARGET_ID: "crm", SCIM_BASE_URL: "https://scim.invalid/v2", SCIM_BEARER_TOKEN: "fixture" };
    const target = { id, name: "Fixture", email: "provisioning-race@removal.test", image: null };
    expect(await scimAccountsStillOn(shared, id)).toEqual([]);
    const op = await createScimOperation(shared, { targetId: "crm", userId: id, operation: "create" });
    expect(op).not.toBeNull();
    await db.prepare(`INSERT INTO "oauthClient" (id, clientId, redirectUris, userId) VALUES ('race-client', 'race-client', '[]', ?)`).bind(id).run();
    expect(await eraseUser(shared, target, adminId)).toEqual(["crm"]);
    expect(await exists(id)).toBeTrue();
    expect(await db.prepare('SELECT userId FROM "oauthClient" WHERE id = ?').bind("race-client").first("userId")).toBe(id);
    expect(await db.prepare("SELECT status FROM scim_operations WHERE id = ?").bind(op).first("status")).toBe("pending");

    await db.prepare("UPDATE scim_operations SET status = 'failed' WHERE id = ?").bind(op).run();
    expect(await eraseUser(shared, target, adminId)).toEqual([]);
    expect(await exists(id)).toBeFalse();
    expect(await createScimOperation(shared, { targetId: "crm", userId: id, operation: "create" })).toBeNull();
  });

  test("someone who is not an administrator removes nobody", async () => {
    const victim = await person("victim");
    await person("plain");
    jar.clear();
    expect((await call("POST", "/api/auth/sign-in/email", { email: "plain@removal.test", password })).status).toBe(200);
    expect((await ask(victim)).status).toBe(403);
    expect((await remove(victim)).status).toBe(403);
    expect(await exists(victim)).toBeTrue();
  });
});
