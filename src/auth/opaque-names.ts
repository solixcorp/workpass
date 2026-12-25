/**
 * Sign-in names and their OPAQUE records.
 *
 * An account signs in with its address and, when it has one, a login name. The
 * OPRF key of an exchange is derived from the credential identifier, so every
 * name is registered and evaluated under itself: the answer to
 * /api/opaque/auth/start for a name depends on that name alone, for a known, an
 * unknown or a renamed one, and two names of one account cannot be linked.
 *
 * The account's row in opaque_credential_records is the password itself (the
 * record of the address it was set under, which every release reads).
 * opaque_name_records holds the records of the other names. Each is bound to
 * the password row it was made with (`main_digest`, also in its sealing
 * context) and counts only while that row is unchanged: any release that
 * replaces or removes the password ends them, and no statement of an older
 * release reports a different change count because of them.
 */

import type { Env } from "../env";
import { sealString, unsealString } from "../crypto/sealed";
import { hashSessionToken } from "../users/login-history";
import { base64Decode, base64Encode } from "./opaque";

export type NamedRecord = { identity: string; sealed: string; primary: boolean };
type Row = NamedRecord & { digest: string | null };
/** `expected`: the exchange with the proof's blinded password; `freshExpected`: the one with the client's own. */
export type StagedRecord = { identity: string; sealed: string; expected: number[]; freshExpected: number[] };
export type NameTicket = {
  userId: string; names: string[]; pending: string[]; snapshot: string; blinded: string | null; staged: StagedRecord[];
};

const TICKET_TTL_MS = 2 * 60 * 1000;

/** The names lookupUser finds an account under: its address, then a login name that is not mail-shaped. */
export function namesOf(row: { email: string | null; username: string | null }): string[] {
  const names = row.email ? [row.email] : [];
  if (row.username && !row.username.includes("@") && !names.includes(row.username)) names.push(row.username);
  return names;
}

export async function signInNames(env: Env, userId: string): Promise<string[]> {
  const row = await env.DB.prepare('SELECT lower(email) AS email, lower(username) AS username FROM "user" WHERE id = ?')
    .bind(userId).first<{ email: string | null; username: string | null }>();
  return row ? namesOf(row) : [];
}

/** A digest naming one stored record (a sealed value is unique per write). */
export async function recordDigest(sealed: string): Promise<string> {
  return base64Encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`opaque-record:${sealed}`))));
}

async function rows(env: Env, userId: string): Promise<Row[]> {
  const result = await env.DB.prepare(
    `SELECT credential_identifier AS identity, record AS sealed, 1 AS main, NULL AS digest FROM opaque_credential_records WHERE user_id = ?
     UNION ALL SELECT credential_identifier, record, 0, main_digest FROM opaque_name_records WHERE user_id = ?`,
  ).bind(userId, userId).all<{ identity: string; sealed: string; main: number; digest: string | null }>();
  return result.results.map((row) => ({ identity: row.identity, sealed: row.sealed, primary: row.main === 1, digest: row.digest }));
}

/**
 * The records that open with the account's password now: its own, and the
 * name records made with it. A read that fails counts as none, as for an unknown name.
 */
export async function credentialRecords(env: Env, userId: string): Promise<NamedRecord[]> {
  const all = await rows(env, userId).catch(() => [] as Row[]);
  const main = all.find((row) => row.primary);
  if (!main) return [];
  const digest = await recordDigest(main.sealed);
  return all.filter((row) => row.primary || row.digest === digest).map(({ identity, sealed, primary }) => ({ identity, sealed, primary }));
}

const recordAad = (userId: string, name: string | null, digest: string | null) =>
  name === null ? `opaque_record:${userId}` : `opaque_record:${userId}:${name}:${digest}`;

/** A name record, sealed to its account, its name and the password row it was made with. */
export async function sealNameRecord(env: Env, userId: string, name: string, bytes: Uint8Array, primarySealed: string) {
  const digest = await recordDigest(primarySealed);
  return { identity: name, digest, sealed: await sealString(env, JSON.stringify(Array.from(bytes)), recordAad(userId, name, digest)) };
}

export async function openRecord(env: Env, userId: string, record: NamedRecord, primarySealed?: string): Promise<Uint8Array> {
  const digest = record.primary ? null : await recordDigest(primarySealed ?? (await rows(env, userId)).find((row) => row.primary)?.sealed ?? "");
  const parsed = JSON.parse(await unsealString(env, record.sealed, recordAad(userId, record.primary ? null : record.identity, digest))) as unknown;
  return typeof parsed === "string" ? base64Decode(parsed) : Uint8Array.from(Array.isArray(parsed) ? parsed as number[] : []);
}

const PASSWORD_UNCHANGED = "EXISTS (SELECT 1 FROM opaque_credential_records WHERE user_id = ? AND record = ?)";
const CURRENT_NAME = `EXISTS (SELECT 1 FROM "user" WHERE id = ? AND (lower(email) = ? OR (lower(username) = ? AND instr(?, '@') = 0)))`;
/** As lookupUser reads a name: a mail-shaped one is an address. */
const ANOTHER_ACCOUNTS = `EXISTS (SELECT 1 FROM "user" WHERE id != ? AND CASE WHEN instr(?, '@') > 0 THEN lower(email) = ? ELSE lower(username) = ? END)`;

/**
 * Replaces every name record of the account with `records`, which a client
 * made with the password the account's row holds as `primarySealed`, sealed
 * by sealNameRecord for that row. A record for a name the account does not
 * have is dropped; nothing is written once the password has changed since.
 */
export function replaceNameRecords(env: Env, userId: string, primarySealed: string, records: Array<{ identity: string; sealed: string; digest: string }>, now: string): D1PreparedStatement[] {
  return [
    env.DB.prepare(`DELETE FROM opaque_name_records WHERE user_id = ? AND ${PASSWORD_UNCHANGED}`).bind(userId, userId, primarySealed),
    ...records.map(({ identity, sealed, digest }) => env.DB.prepare(
      `INSERT INTO opaque_name_records (user_id, credential_identifier, record, created_at, updated_at, main_digest)
       SELECT ?, ?, ?, ?, ?, ? WHERE ${PASSWORD_UNCHANGED} AND ${CURRENT_NAME}
       ON CONFLICT (user_id, credential_identifier) DO UPDATE SET record = excluded.record, updated_at = excluded.updated_at,
         main_digest = excluded.main_digest`,
    ).bind(userId, identity, sealed, now, now, digest, userId, primarySealed, userId, identity, identity, identity)),
  ];
}

/**
 * Stores records an exchange showed to open, for the ticket's names that are
 * still allowed: a name the account still has, or a waiting one no other
 * account has; and only while the password is the one the ticket was given for.
 */
export function addNameRecords(env: Env, ticket: NameTicket, records: Array<{ identity: string; sealed: string }>, now: string, digest: string): D1PreparedStatement[] {
  return records.map(({ identity, sealed }) => {
    // Both conditions take (account, name, name, name).
    const allowed = ticket.pending.includes(identity) ? `NOT ${ANOTHER_ACCOUNTS}` : CURRENT_NAME;
    const allowedValues = [ticket.userId, identity, identity, identity];
    return env.DB.prepare(
      `INSERT INTO opaque_name_records (user_id, credential_identifier, record, created_at, updated_at, main_digest)
       SELECT ?, ?, ?, ?, ?, ? WHERE ${PASSWORD_UNCHANGED} AND ${allowed}
         AND NOT EXISTS (SELECT 1 FROM opaque_credential_records WHERE user_id = ? AND credential_identifier = ?)
       ON CONFLICT (user_id, credential_identifier) DO UPDATE SET record = excluded.record, updated_at = excluded.updated_at,
         main_digest = excluded.main_digest`,
    ).bind(ticket.userId, identity, sealed, now, now, digest, ticket.userId, ticket.snapshot, ...allowedValues, ticket.userId, identity);
  });
}

/** Whether another account signs in under `name`. */
export async function nameOfAnotherAccount(env: Env, userId: string, name: string): Promise<boolean> {
  return Boolean(await env.DB.prepare(`SELECT 1 AS taken WHERE ${ANOTHER_ACCOUNTS}`).bind(userId, name, name, name).first());
}

/**
 * The account's address moves to a record made for it (a self-service change
 * registers one first), so that every release, also an older one after a
 * rollback, signs the new address in. The other name records are bound to
 * that row again; the password itself does not change.
 */
export async function moveAddressStatements(env: Env, userId: string, email: string): Promise<D1PreparedStatement[]> {
  const all = await rows(env, userId);
  const main = all.find((row) => row.primary);
  if (!main || main.identity === email) return [];
  const digest = await recordDigest(main.sealed);
  const record = all.find((row) => !row.primary && row.identity === email && row.digest === digest);
  if (!record) return [];
  const moved = await sealString(env, JSON.stringify(Array.from(await openRecord(env, userId, record, main.sealed))), recordAad(userId, null, null));
  const others = await Promise.all(all.filter((row) => !row.primary && row.identity !== email && row.digest === digest)
    .map(async (row) => sealNameRecord(env, userId, row.identity, await openRecord(env, userId, row, main.sealed), moved)));
  const db = env.DB;
  return [
    db.prepare(`UPDATE opaque_credential_records SET record = ?, credential_identifier = ?
      WHERE user_id = ? AND record = ? AND EXISTS (SELECT 1 FROM "user" WHERE id = ? AND lower(email) = ?)`)
      .bind(moved, email, userId, main.sealed, userId, email),
    db.prepare(`DELETE FROM opaque_name_records WHERE user_id = ? AND credential_identifier = ? AND ${PASSWORD_UNCHANGED}`)
      .bind(userId, email, userId, moved),
    ...others.map((other) => db.prepare(`UPDATE opaque_name_records SET record = ?, main_digest = ?
      WHERE user_id = ? AND credential_identifier = ? AND main_digest = ? AND ${PASSWORD_UNCHANGED}`)
      .bind(other.sealed, other.digest, userId, other.identity, digest, userId, moved)),
  ];
}

/** Removes name records no longer bound to the account's password row, unless that row changes meanwhile. */
function removeStale(env: Env, userId: string, primarySealed: string, digest: string): D1PreparedStatement {
  return env.DB.prepare(`DELETE FROM opaque_name_records WHERE user_id = ? AND main_digest IS NOT ? AND ${PASSWORD_UNCHANGED}`)
    .bind(userId, digest, userId, primarySealed);
}

async function ticketDigest(ticket: string): Promise<string> {
  return base64Encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`opaque-name-ticket:${ticket}`))));
}

/**
 * After the password was proved on `sessionToken` with the blinded password
 * `blinded`: the names of the account without a record of their own, and the
 * `pending` ones no other account has, with a ticket for adding their records.
 * Only the client that proved the password receives it. Callers skip this
 * while the session owes a second factor.
 */
export async function offerNameRecords(
  env: Env, userId: string, sessionToken: string, blinded: string | null, pending: string[] = [], proved: string | null = null,
): Promise<{ ticket: string; credentialIdentifiers: string[] } | null> {
  if (!blinded || !proved) return null;
  const [names, all] = await Promise.all([signInNames(env, userId), rows(env, userId)]);
  const main = all.find((row) => row.primary);
  if (!main) return null;
  const digest = await recordDigest(main.sealed);
  // `proved`: the record the password was proved against. It must be one of the
  // records read here, so the ticket's snapshot is that password's row.
  const current = await Promise.all(all.filter((row) => row.primary || row.digest === digest).map((row) => recordDigest(row.sealed)));
  if (!current.includes(proved)) return null;
  if (all.some((row) => !row.primary && row.digest !== digest)) await removeStale(env, userId, main.sealed, digest).run();
  const has = (name: string) => all.some((row) => row.identity === name && (row.primary || row.digest === digest));
  const valid = (name: string) => name.length > 0 && name.length <= 256 && !has(name);
  const missing = names.filter(valid);
  const waiting: string[] = [];
  for (const name of pending) {
    if (valid(name) && !names.includes(name) && !waiting.includes(name) && !await nameOfAnotherAccount(env, userId, name)) waiting.push(name);
  }
  if (missing.length + waiting.length === 0) return null;
  const ticket = base64Encode(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM opaque_name_tickets WHERE expires_at <= ?").bind(new Date(now).toISOString()),
    env.DB.prepare(`INSERT INTO opaque_name_tickets (ticket_digest, user_id, session_digest, names, pending, record_snapshot, blinded, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(await ticketDigest(ticket), userId, await hashSessionToken(sessionToken),
      JSON.stringify(missing), JSON.stringify(waiting), main.sealed, blinded, new Date(now + TICKET_TTL_MS).toISOString()),
  ]);
  return { ticket, credentialIdentifiers: [...missing, ...waiting] };
}

const WAIT_TTL_MS = 5 * 60 * 1000;

/**
 * A password sign-in that owes its second factor offers nothing yet. When some
 * name of the account has no record, it keeps for that session what an offer
 * needs once the factor is in: the blinded password and the record it was
 * proved against. The client keeps the password in memory meanwhile.
 */
export async function waitForSecondFactor(env: Env, userId: string, sessionToken: string, blinded: string | null, digest: string | null): Promise<void> {
  if (!blinded || !digest) return;
  const [names, records] = await Promise.all([signInNames(env, userId), credentialRecords(env, userId)]);
  if (names.every((name) => records.some((record) => record.identity === name))) return;
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM opaque_name_waits WHERE expires_at <= ?").bind(new Date(now).toISOString()),
    env.DB.prepare(`INSERT INTO opaque_name_waits (session_digest, user_id, blinded, record_digest, expires_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (session_digest) DO UPDATE SET user_id = excluded.user_id, blinded = excluded.blinded,
        record_digest = excluded.record_digest, expires_at = excluded.expires_at`)
      .bind(await hashSessionToken(sessionToken), userId, blinded, digest, new Date(now + WAIT_TTL_MS).toISOString()),
  ]);
}

/** The session's waiting offer, spent. */
export async function takeWait(env: Env, userId: string, sessionToken: string): Promise<{ blinded: string; digest: string } | null> {
  const row = await env.DB.prepare(`DELETE FROM opaque_name_waits WHERE session_digest = ? AND user_id = ? AND expires_at > ?
    RETURNING blinded, record_digest`).bind(await hashSessionToken(sessionToken), userId, new Date().toISOString())
    .first<{ blinded: string; record_digest: string }>();
  return row ? { blinded: row.blinded, digest: row.record_digest } : null;
}

const stringList = (value: string | null) => {
  const parsed = value ? JSON.parse(value) as unknown : [];
  return Array.isArray(parsed) && parsed.every((name) => typeof name === "string") ? parsed as string[] : null;
};

/** The ticket, for the session it was given to. `consume` spends it. */
export async function nameTicket(env: Env, ticket: unknown, sessionToken: string, consume: boolean): Promise<NameTicket | null> {
  if (typeof ticket !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(ticket)) return null;
  const columns = "user_id, names, pending, record_snapshot, blinded, staged";
  const sql = consume
    ? `DELETE FROM opaque_name_tickets WHERE ticket_digest = ? AND session_digest = ? AND expires_at > ? RETURNING ${columns}`
    : `SELECT ${columns} FROM opaque_name_tickets WHERE ticket_digest = ? AND session_digest = ? AND expires_at > ?`;
  const row = await env.DB.prepare(sql).bind(await ticketDigest(ticket), await hashSessionToken(sessionToken), new Date().toISOString())
    .first<{ user_id: string; names: string; pending: string | null; record_snapshot: string; blinded: string | null; staged: string | null }>();
  if (!row) return null;
  const names = stringList(row.names);
  const pending = stringList(row.pending);
  const staged = row.staged ? JSON.parse(row.staged) as StagedRecord[] : [];
  if (!names || !pending || !Array.isArray(staged)) return null;
  return { userId: row.user_id, names, pending, snapshot: row.record_snapshot, blinded: row.blinded, staged };
}

/** Keeps the records sent with the ticket until the exchange against each is finished. */
export async function stageNameRecords(env: Env, ticket: string, staged: StagedRecord[]): Promise<boolean> {
  const result = await env.DB.prepare("UPDATE opaque_name_tickets SET staged = ? WHERE ticket_digest = ? AND expires_at > ?")
    .bind(JSON.stringify(staged), await ticketDigest(ticket), new Date().toISOString()).run();
  return result.meta.changes === 1;
}
