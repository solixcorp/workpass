import type { Env } from "../env";
import { workpassClientId } from "../auth/workpass";

/** Existing organizations retain their internal behavior on migration. */
export async function ensureExternalAccountTables(env: Env): Promise<void> {
  const columns = await env.DB.prepare("PRAGMA table_info(accounts)").all<{ name: string }>();
  if (!columns.results.some((column) => column.name === "kind")) {
    await env.DB.prepare("ALTER TABLE accounts ADD COLUMN kind TEXT NOT NULL DEFAULT 'internal' CHECK (kind IN ('internal', 'external'))").run();
  }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS account_applications (
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    PRIMARY KEY (account_id, application_id)
  )`).run();
  // This survives removal of the last membership. Otherwise removing an
  // external user would silently restore the platform's open-app default.
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS external_account_users (
    user_id TEXT PRIMARY KEY NOT NULL,
    restricted_at TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS restrict_external_account_member
    AFTER INSERT ON account_members
    WHEN EXISTS (SELECT 1 FROM accounts WHERE id = NEW.account_id AND kind = 'external')
    BEGIN
      INSERT OR IGNORE INTO external_account_users (user_id, restricted_at) VALUES (NEW.user_id, NEW.granted_at);
    END`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO external_account_users (user_id, restricted_at)
    SELECT m.user_id, m.granted_at FROM account_members m JOIN accounts a ON a.id = m.account_id
    WHERE a.kind = 'external'`).run();
}

export async function accountApplicationIds(env: Env, accountId: string): Promise<string[]> {
  const rows = await env.DB.prepare("SELECT application_id AS id FROM account_applications WHERE account_id = ? ORDER BY application_id")
    .bind(accountId).all<{ id: string }>();
  return rows.results.map((row) => row.id);
}

/** Replace the allowlist in one transaction; an empty list means no apps. */
export async function setAccountApplications(env: Env, accountId: string, applicationIds: string[]): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM account_applications WHERE account_id = ?").bind(accountId),
    env.DB.prepare(`INSERT INTO account_applications (account_id, application_id)
      SELECT ?, value FROM json_each(?)`).bind(accountId, JSON.stringify([...new Set(applicationIds)])),
  ]);
}

/** A hard boundary independent of the active organization and policy mode. */
export async function externalOrganizationAllows(env: Env, userId: string, subject: string): Promise<boolean> {
  const restricted = await env.DB.prepare("SELECT 1 FROM external_account_users WHERE user_id = ?")
    .bind(userId).first();
  if (!restricted) return true;
  const user = await env.DB.prepare('SELECT role FROM "user" WHERE id = ?')
    .bind(userId).first<{ role: string | null }>();
  // Managing an external organization must not restrict its platform admin.
  if (user?.role?.split(",").includes("admin")) return true;
  const colon = subject.indexOf(":");
  const protocol = subject.slice(0, colon);
  const binding = subject.slice(colon + 1);
  const apps = await env.DB.prepare(protocol === "app"
    ? "SELECT id, protocol, binding FROM applications WHERE slug = ?"
    : "SELECT id, protocol, binding FROM applications WHERE protocol = ? AND binding = ?")
    .bind(...(protocol === "app" ? [binding] : [protocol, binding]))
    .all<{ id: string; protocol: string; binding: string | null }>();
  if (apps.results.length !== 1) return false;
  const app = apps.results[0]!;
  // Everyone needs the first-party portal for profile, security and enrollment.
  if (app.protocol === "oidc" && app.binding === await workpassClientId(env)) return true;
  const allowed = await env.DB.prepare(`SELECT 1 FROM account_applications g
    JOIN account_members m ON m.account_id = g.account_id
    JOIN accounts a ON a.id = m.account_id
    WHERE m.user_id = ? AND g.application_id = ? AND a.kind = 'external' LIMIT 1`)
    .bind(userId, app.id).first();
  return allowed !== null;
}
