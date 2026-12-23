/**
 * The better-auth password hooks act only on the account the endpoint itself
 * proved (session, reset token, or an administrator naming a user), and only
 * after the endpoint succeeded. A body `userId` from an anonymous caller must
 * neither rewrite another account's password metadata nor serve as a
 * password-history oracle.
 *
 * `bun test tests/policies/password-hook-target.test.ts`
 */

import { describe, expect, test } from "bun:test";
import { createTestD1 } from "../test-d1";
import { ensureApplicationTables } from "../../src/db/schema";
import { createPasswordPolicyHooks, endpointSucceeded } from "../../src/policies/auth-hooks";
import { getPasswordMeta, passwordHistoryAppend } from "../../src/policies/password";
import { PASSWORD_ENTRY_REF } from "../../src/policies/password-entry";

async function setup() {
  const db = createTestD1().db;
  await ensureApplicationTables({ DB: db } as never);
  await db.prepare(`CREATE TABLE IF NOT EXISTS "user" (id TEXT PRIMARY KEY, email TEXT, name TEXT, username TEXT, role TEXT, banned TEXT)`).run();
  for (const id of ["victim", "resetter"]) {
    await db.prepare(`INSERT INTO "user" (id, email, name, username, role) VALUES (?, ?, ?, ?, 'user')`).bind(id, `${id}@example.test`, id, id).run();
  }
  const env = { DB: db, REPUTATION_EXPIRY_HOURS: "72" } as never;
  return { db, env, hooks: createPasswordPolicyHooks(env) };
}

/** What better-auth hands an after-hook when the endpoint threw. */
const apiError = Object.assign(new Error("Invalid token"), { status: "BAD_REQUEST", statusCode: 400 });

const liveReset = (userId: string) => ({
  internalAdapter: {
    findVerificationValue: async (identifier: string) =>
      identifier === "reset-password:good-token" ? { value: userId, expiresAt: new Date(Date.now() + 60_000) } : null,
  },
});

describe("password hook targets", () => {
  test("success detection reads APIError status codes, never a body's `status` field", () => {
    expect(endpointSucceeded(apiError)).toBe(false);
    expect(endpointSucceeded({ status: true })).toBe(true);
    expect(endpointSucceeded({ status: false, token: "x" })).toBe(true);
    expect(endpointSucceeded(new Response(null, { status: 401 }))).toBe(false);
    expect(endpointSucceeded(undefined)).toBe(false);
  });

  test("a failed reset naming a victim in the body leaves the victim untouched", async () => {
    const { env, hooks } = await setup();
    await hooks.before({ path: "/reset-password", body: { token: "bogus", newPassword: "Attacker-Chosen-91!", userId: "victim" }, context: liveReset("resetter") });
    await hooks.after({
      path: "/reset-password",
      body: { token: "bogus", newPassword: "Attacker-Chosen-91!", userId: "victim" },
      context: { ...liveReset("resetter"), returned: apiError },
    });
    expect(await getPasswordMeta(env, "victim")).toBeNull();
  });

  test("a successful reset records the token's account, not the body's", async () => {
    const { env, hooks } = await setup();
    const body = { token: "good-token", newPassword: "Fresh-Reset-Pass-55!", userId: "victim" };
    await hooks.before({ path: "/reset-password", body, context: liveReset("resetter") });
    // The token is consumed by the endpoint, so the after-hook cannot look it up again.
    await hooks.after({ path: "/reset-password", body, context: { internalAdapter: { findVerificationValue: async () => null }, returned: { status: true } } });
    expect(await getPasswordMeta(env, "resetter")).not.toBeNull();
    expect(await getPasswordMeta(env, "victim")).toBeNull();
  });

  test("the history check never runs against an account the caller has not proven", async () => {
    const { db, env, hooks } = await setup();
    await passwordHistoryAppend(env, "victim", "Old-Victim-Password-1!");
    const policyId = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO policies (id, name, type, config, enabled, execution_logging, created_by, created_at)
       VALUES (?, 'unique', 'password_uniqueness', '{"count":5}', 1, 0, 'admin', ?)`,
    ).bind(policyId, new Date().toISOString()).run();
    await db.prepare(
      `INSERT INTO policy_bindings (id, target, target_ref, policy_id, bind_user_id, bind_group_id, order_index, mode, negate,
         failure_result, enabled, created_by, created_at)
       VALUES (?, 'password_entry', ?, ?, NULL, NULL, 0, 'all', 0, 'fail', 1, 'admin', ?)`,
    ).bind(crypto.randomUUID(), PASSWORD_ENTRY_REF, policyId, new Date().toISOString()).run();

    const guess = { userId: "victim", currentPassword: "x", newPassword: "Old-Victim-Password-1!" };
    // Anonymous caller: no verdict either way (the endpoint itself answers 401).
    expect(await hooks.before({ path: "/change-password", body: guess })).toBeUndefined();
    // Non-admin session naming someone else on the admin surface: same.
    expect(await hooks.before({ path: "/admin/set-user-password", body: guess, context: { session: { user: { id: "resetter", role: "user" } } } })).toBeUndefined();
    // The victim's own session, or an administrator: the reuse rule applies.
    await expect(hooks.before({ path: "/change-password", body: guess, context: { session: { user: { id: "victim" } } } })).rejects.toThrow("used before");
    await expect(hooks.before({ path: "/admin/set-user-password", body: guess, context: { session: { user: { id: "resetter", role: "admin" } } } })).rejects.toThrow("used before");
  });
});
