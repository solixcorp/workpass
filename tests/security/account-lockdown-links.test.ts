import { describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { TestD1 } from "../helpers/test-d1";
import { ensureApplicationTables } from "../../src/db/schema";
import { ensureAccountLifecycleGuards } from "../../src/db/account-lifecycle";
import { performAccountLockdown } from "../../src/security/account-lockdown";
import { findOpenActivation, issueActivationLink } from "../../src/security/account-activation";

/**
 * Lockdown and the outstanding credentials it must close: an open activation
 * or reset link would let its holder set a password on the locked account,
 * and a ban SCIM applied earlier must not let SCIM reactivate it. The report
 * still counts what was revoked when the ban trigger did the revoking.
 */

async function setup(withTrigger: boolean) {
  const db = new TestD1();
  db.exec(`
    CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT, banned INTEGER, "banReason" TEXT, "banExpires" INTEGER, "updatedAt" TEXT);
    CREATE TABLE "session" (id TEXT PRIMARY KEY, token TEXT, "userId" TEXT);
    CREATE TABLE account (id TEXT PRIMARY KEY, "userId" TEXT, providerId TEXT, password TEXT);
  `);
  const env = { DB: db as unknown as Env["DB"], AUTH_SECRET: "lockdown-links-secret-0123456789abcdef", AUTH_BASE_URL: "https://idp.test" } as unknown as Env;
  await ensureApplicationTables(env);
  if (!withTrigger) db.exec("DROP TRIGGER user_ban_ends_sign_in_state");
  db.exec(`INSERT INTO "user" (id, email, banned, "updatedAt") VALUES ('u1', 'u1@idp.test', 0, '2026-11-01T00:00:00Z')`);
  db.exec(`INSERT INTO "session" (id, token, "userId") VALUES ('s1', 'tok-1', 'u1'), ('s2', 'tok-2', 'u1')`);
  db.exec(`INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at)
           VALUES ('td1', 'u1', 'd1', 'Laptop', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2099-01-01T00:00:00Z')`);
  return { db, env };
}

describe("account lockdown closes links", () => {
  for (const withTrigger of [true, false]) {
    test(`open activation links are burned and redemption refused (ban trigger ${withTrigger ? "installed" : "absent"})`, async () => {
      const { db, env } = await setup(withTrigger);
      const link = await issueActivationLink({ env, userId: "u1", actorUserId: "admin" });
      expect(await findOpenActivation(env, link.token)).not.toBeNull();
      db.exec(`INSERT INTO scim_deactivations (user_id, deactivated_at) VALUES ('u1', '2026-11-01T00:00:00Z')`);

      const result = await performAccountLockdown({ env, userId: "u1", actorUserId: "admin", source: "admin", reason: "compromise" });
      expect(result.status).toBe("performed");
      expect(result.revokedSessions).toBe(2);
      expect(result.revokedTrustedDevices).toBe(1);
      const open = await db.prepare("SELECT COUNT(*) AS n FROM account_activation_tokens WHERE user_id = 'u1' AND used_at IS NULL").first<{ n: number }>();
      expect(open!.n).toBe(0);
      expect(await findOpenActivation(env, link.token)).toBeNull();
      const claim = await db.prepare("SELECT COUNT(*) AS n FROM scim_deactivations WHERE user_id = 'u1'").first<{ n: number }>();
      expect(claim!.n).toBe(0);
    });
  }

  test("a lockdown over an existing SCIM ban takes SCIM's claim away", async () => {
    const { db, env } = await setup(true);
    db.exec(`UPDATE "user" SET banned = 1 WHERE id = 'u1'`);
    db.exec(`INSERT INTO scim_deactivations (user_id, deactivated_at) VALUES ('u1', '2026-11-01T00:00:00Z')`);
    const result = await performAccountLockdown({ env, userId: "u1", actorUserId: "admin", source: "admin", reason: "compromise" });
    expect(result.status).toBe("already_locked");
    const claim = await db.prepare("SELECT COUNT(*) AS n FROM scim_deactivations WHERE user_id = 'u1'").first<{ n: number }>();
    expect(claim!.n).toBe(0);
  });

  test("the guards install idempotently and skip a partial schema", async () => {
    const { env } = await setup(true);
    await ensureAccountLifecycleGuards(env);
    const bare = new TestD1();
    await ensureAccountLifecycleGuards({ DB: bare as unknown as Env["DB"] } as unknown as Env);
    const triggers = await bare.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'trigger'").first<{ n: number }>();
    expect(triggers!.n).toBe(0);
  });
});
