import type { Env } from "../env";

/** Reservations made before this moment no longer hold a login name. */
const PROFILE_USERNAME_RESERVATION_CUTOFF = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-90 days')";

export async function ensureProfileChangeSchema(env: Env): Promise<void> {
  const db = env.DB;
  await db.prepare(`CREATE TABLE IF NOT EXISTS profile_email_changes (
    user_id TEXT PRIMARY KEY NOT NULL, session_digest TEXT NOT NULL, old_email TEXT NOT NULL,
    email TEXT NOT NULL, id TEXT NOT NULL, code_hash TEXT NOT NULL, sent_at TEXT NOT NULL, expires_at TEXT NOT NULL
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS profile_email_changes_expiry_idx ON profile_email_changes(expires_at)").run();
  const columns = (await db.prepare('PRAGMA table_info("user")').all<{ name: string }>()).results;
  if (columns.some(({ name }) => name === "phoneNumber")) {
    await db.prepare(`CREATE TRIGGER IF NOT EXISTS cancel_old_phone_codes AFTER UPDATE OF "phoneNumber" ON "user"
      WHEN NEW."phoneNumber" IS NOT OLD."phoneNumber" BEGIN
        UPDATE phone_verifications SET code_hash = '' WHERE user_id = NEW.id;
        DELETE FROM login_codes WHERE user_id = NEW.id AND channel = 'sms';
        DELETE FROM sign_out_links WHERE user_id = NEW.id;
      END`).run();
  }
  await db.prepare(`CREATE TABLE IF NOT EXISTS account_invitation_recipients (
    email TEXT NOT NULL, token TEXT NOT NULL REFERENCES account_invitations(token) ON DELETE CASCADE,
    PRIMARY KEY (email, token)
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS account_invitation_recipients_token_idx ON account_invitation_recipients(token)").run();
  await db.prepare(`INSERT OR IGNORE INTO account_invitation_recipients (email, token)
    SELECT lower(deliver_to), token FROM account_invitations WHERE deliver_to IS NOT NULL AND consumed_at IS NULL AND revoked_at IS NULL`).run();
  if (!columns.some(({ name }) => name === "username")) return;
  if (!columns.some(({ name }) => name === "profile_username_self_assigned")) {
    await db.prepare('ALTER TABLE "user" ADD COLUMN profile_username_self_assigned INTEGER NOT NULL DEFAULT 0').run();
  }
  // A login name a person gave up in self-service stays theirs to take back
  // for 90 days. Administrator, SCIM and directory writes never create a
  // reservation and may assign a reserved name, which ends the reservation.
  await db.prepare(`CREATE TABLE IF NOT EXISTS profile_username_reservations (
    username TEXT PRIMARY KEY NOT NULL, owner_id TEXT NOT NULL, reserved_at TEXT
  )`).run();
  const now = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS reserve_released_profile_username AFTER UPDATE OF username ON "user"
    WHEN NEW.profile_username_self_assigned = 1 AND OLD.username IS NOT NULL AND lower(NEW.username) IS NOT lower(OLD.username)
      AND NOT EXISTS (SELECT 1 FROM "user" WHERE lower(username) = lower(OLD.username)) BEGIN
      INSERT INTO profile_username_reservations (username, owner_id, reserved_at) VALUES (lower(OLD.username), OLD.id, ${now})
        ON CONFLICT(username) DO UPDATE SET owner_id = excluded.owner_id, reserved_at = excluded.reserved_at;
    END`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS require_reserved_username_owner_update BEFORE UPDATE OF username ON "user"
    WHEN NEW.profile_username_self_assigned = 1 AND NEW.username IS NOT NULL AND lower(NEW.username) IS NOT lower(OLD.username)
      AND EXISTS (SELECT 1 FROM profile_username_reservations WHERE username = lower(NEW.username) AND owner_id != NEW.id
        AND reserved_at > ${PROFILE_USERNAME_RESERVATION_CUTOFF})
    BEGIN SELECT RAISE(ABORT, 'profile username conflict'); END`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS release_claimed_profile_username_insert AFTER INSERT ON "user" WHEN NEW.username IS NOT NULL BEGIN
      DELETE FROM profile_username_reservations WHERE username = lower(NEW.username);
    END`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS release_claimed_profile_username_update AFTER UPDATE OF username ON "user"
    WHEN NEW.username IS NOT NULL AND lower(NEW.username) IS NOT lower(OLD.username) BEGIN
      DELETE FROM profile_username_reservations WHERE username = lower(NEW.username);
    END`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS release_removed_user_usernames AFTER DELETE ON "user" BEGIN
      DELETE FROM profile_username_reservations WHERE owner_id = OLD.id;
    END`).run();

  // Preserve existing rows with legacy capitalization. The checks only run
  // when a writer introduces a new identifier, also when two writers race.
  for (const column of ["email", "username"] as const) {
    await db.prepare(`CREATE INDEX IF NOT EXISTS user_lower_${column}_idx ON "user"(lower(${column}))`).run();
    for (const operation of ["INSERT", `UPDATE OF ${column}`]) {
      const update = operation !== "INSERT";
      await db.prepare(`CREATE TRIGGER IF NOT EXISTS user_case_unique_${column}_${update ? "update" : "insert"}
        BEFORE ${operation} ON "user" WHEN NEW.${column} IS NOT NULL ${update ? `AND lower(NEW.${column}) IS NOT lower(OLD.${column})` : ""}
        AND EXISTS (SELECT 1 FROM "user" WHERE id != NEW.id AND lower(${column}) = lower(NEW.${column}))
        BEGIN SELECT RAISE(ABORT, 'profile ${column} conflict'); END`).run();
    }
  }
  await db.prepare(`CREATE INDEX IF NOT EXISTS account_invitations_delivery_idx ON account_invitations(lower(deliver_to)) WHERE consumed_at IS NULL AND revoked_at IS NULL`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS revoke_old_mailbox_invitations AFTER UPDATE OF email ON "user"
    WHEN lower(NEW.email) IS NOT lower(OLD.email) BEGIN
      UPDATE account_invitations SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        WHERE consumed_at IS NULL AND revoked_at IS NULL
          AND token IN (SELECT token FROM account_invitation_recipients WHERE email = lower(OLD.email));
    END`).run();
  await db.prepare(`CREATE TRIGGER IF NOT EXISTS cancel_old_email_codes AFTER UPDATE OF email ON "user"
    WHEN lower(NEW.email) IS NOT lower(OLD.email) BEGIN
      DELETE FROM profile_email_changes WHERE user_id = NEW.id;
      DELETE FROM login_codes WHERE user_id = NEW.id;
      DELETE FROM sign_out_links WHERE user_id = NEW.id;
      DELETE FROM mfa_enroll_gates WHERE user_id = NEW.id;
      DELETE FROM mfa_gate_transcripts WHERE user_id = NEW.id;
      DELETE FROM mfa_enroll_verifications WHERE user_id = NEW.id;
      UPDATE account_activation_tokens SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE user_id = NEW.id AND used_at IS NULL;
      UPDATE account_recovery_tokens SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE user_id = NEW.id AND used_at IS NULL;
      UPDATE account_invitations SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        WHERE lower(deliver_to) = lower(OLD.email) AND consumed_at IS NULL AND revoked_at IS NULL;
    END`).run();
  const verification = (await db.prepare("PRAGMA table_info(verification)").all<{ name: string }>()).results;
  if (verification.some(({ name }) => name === "identifier")) {
    await db.prepare(`CREATE TRIGGER IF NOT EXISTS cancel_old_better_auth_reset AFTER UPDATE OF email ON "user"
      WHEN lower(NEW.email) IS NOT lower(OLD.email) BEGIN
        DELETE FROM verification WHERE value = NEW.id AND identifier GLOB 'reset-password:*';
      END`).run();
  }
}

export async function cleanupProfileEmailChanges(env: Env, now: Date): Promise<void> {
  await env.DB.prepare("DELETE FROM profile_email_changes WHERE expires_at <= ?").bind(now.toISOString()).run();
  await env.DB.prepare("DELETE FROM profile_username_reservations WHERE reserved_at <= ?")
    .bind(new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000).toISOString()).run().catch(() => undefined);
}
