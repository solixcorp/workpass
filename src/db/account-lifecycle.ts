import type { Env } from "../env";

/**
 * Account lifecycle guards that must hold whichever path changes the account:
 * SCIM, the Better Auth admin ban, lockdown, or a later addition. They run as
 * D1 triggers, in the same write transaction as the `banned` update, so no
 * caller can forget them.
 *
 * - A ban ends the account's sign-in state: Better Auth only reads `banned`
 *   when it creates a session, so a live session would otherwise keep working
 *   for every surface that trusts getSession. Sessions, their MFA proofs and
 *   trusted devices go (mirroring account lockdown), and open activation or
 *   reset links are burned so they cannot set a password on a disabled account.
 * - `scim_deactivations` records the bans SCIM itself applied. SCIM may only
 *   lift those; any other ban (admin, lockdown, a re-ban over SCIM's) clears
 *   the row and with it SCIM's right to reactivate.
 * - `unconfirmed_email_changes` marks an address a provisioning system wrote
 *   without anyone confirming it, so self-service password links are not
 *   mailed there until an administrator issues one deliberately.
 */
export async function ensureAccountLifecycleGuards(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS scim_deactivations (
      user_id TEXT PRIMARY KEY NOT NULL,
      deactivated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS unconfirmed_email_changes (
      user_id TEXT PRIMARY KEY NOT NULL,
      email TEXT NOT NULL,
      source TEXT NOT NULL,
      changed_at TEXT NOT NULL
    )`,
  ).run();

  const userColumns = await env.DB.prepare('PRAGMA table_info("user")').all<{ name: string }>();
  if (!["id", "banned"].every((name) => userColumns.results.some((column) => column.name === name))) return;
  const tables = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('session', 'session_mfa_proofs', 'trusted_devices', 'account_activation_tokens')",
  ).all<{ name: string }>();
  const present = new Set(tables.results.map((row) => row.name));
  // Isolated callers create only part of the schema; a trigger that names a
  // missing table would make every later ban fail.
  if (!["session", "session_mfa_proofs", "trusted_devices", "account_activation_tokens"].every((name) => present.has(name))) return;

  await env.DB.prepare(
    `CREATE TRIGGER IF NOT EXISTS user_ban_ends_sign_in_state
     AFTER UPDATE OF banned ON "user"
     WHEN NEW.banned = 1
     BEGIN
       DELETE FROM "session" WHERE "userId" = NEW.id;
       DELETE FROM session_mfa_proofs WHERE user_id = NEW.id;
       UPDATE trusted_devices SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE user_id = NEW.id AND revoked_at IS NULL;
       UPDATE account_activation_tokens SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE user_id = NEW.id AND used_at IS NULL;
     END`,
  ).run();
  // Only SCIM's own 0 -> 1 transition keeps its claim; an unban or another
  // path re-asserting the ban takes the decision away from SCIM.
  await env.DB.prepare(
    `CREATE TRIGGER IF NOT EXISTS scim_deactivation_ownership
     AFTER UPDATE OF banned ON "user"
     WHEN NOT (COALESCE(OLD.banned, 0) = 0 AND NEW.banned = 1)
     BEGIN
       DELETE FROM scim_deactivations WHERE user_id = NEW.id;
     END`,
  ).run();
  // Not retroactive by itself: sessions left over from bans applied before
  // the trigger existed are ended once here.
  await env.DB.prepare(
    `DELETE FROM "session" WHERE "userId" IN (SELECT id FROM "user" WHERE banned = 1)`,
  ).run();
}
