/**
 * What the outside IP information service said, kept in D1: one row per address
 * or network and kind, with when it last answered and why it last did not.
 * Additive tables only; an earlier release never reads them.
 */

import type { Env } from "../env";
import { loginHistoryCutoff } from "../security/fingerprint-retention";
import type { IntelKind, SourceFailure } from "./ip-intel-source";

const HOUR = 60 * 60 * 1000;
/** How long an answer counts as current. Older ones are still shown, with their age. */
export const TTL_MS: Record<IntelKind, number> = {
  lookup: 24 * HOUR,
  dnsbl: 24 * HOUR,
  radar: 7 * 24 * HOUR,
  bgp: 7 * 24 * HOUR,
  asncos: 7 * 24 * HOUR,
  heat: 12 * HOUR,
  ping: 10 * 60 * 1000,
};
/** An attempt in flight: others wait for it rather than ask again. */
export const LEASE_MS = 10_000;

export async function ensureIpIntelSchema(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ip_intel_cache (
      subject TEXT NOT NULL,
      kind TEXT NOT NULL,
      data TEXT,
      fetched_at TEXT,
      checked_at TEXT,
      failure TEXT,
      pending_until TEXT,
      PRIMARY KEY (subject, kind)
    )`,
  ).run();
  // What was known about the address when a sign-in happened, beside our own Cloudflare data of that request.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS login_ip_snapshots (
      login_id TEXT PRIMARY KEY NOT NULL,
      ip TEXT NOT NULL,
      edge TEXT,
      snapshot TEXT,
      known_at TEXT,
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS login_ip_snapshots_ip_idx ON login_ip_snapshots (ip, created_at)").run();
  // After 429 or a server error the service is left alone for a while, by every isolate.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ip_intel_backoff (
      id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
      failures INTEGER NOT NULL,
      until TEXT NOT NULL,
      reason TEXT NOT NULL
    )`,
  ).run();
  // Who signed in from an address, and whether any record still names it (src/network/routes.ts).
  const tables = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('login_history', 'audit_events')").all<{ name: string }>();
  const present = new Set(tables.results.map((row) => row.name));
  if (present.has("login_history")) await env.DB.prepare("CREATE INDEX IF NOT EXISTS login_history_ip_idx ON login_history (ip, occurred_at)").run();
  if (present.has("audit_events")) await env.DB.prepare("CREATE INDEX IF NOT EXISTS audit_events_client_ip_idx ON audit_events (client_ip)").run();
}

export interface IntelEntry {
  subject: string;
  kind: IntelKind;
  data: unknown;
  fetchedAt: string | null;
  checkedAt: string | null;
  failure: string | null;
  pendingUntil: string | null;
}

const key = (kind: IntelKind, subject: string) => `${kind}:${subject}`;

function parseData(value: string | null): unknown {
  if (!value) return null;
  try { return JSON.parse(value); } catch { return null; }
}

export async function readEntries(env: Env, pairs: ReadonlyArray<readonly [IntelKind, string]>): Promise<Map<string, IntelEntry>> {
  const found = new Map<string, IntelEntry>();
  if (!pairs.length) return found;
  const rows = await env.DB.prepare(
    `SELECT subject, kind, data, fetched_at AS fetchedAt, checked_at AS checkedAt, failure, pending_until AS pendingUntil
     FROM ip_intel_cache WHERE subject IN (SELECT value FROM json_each(?))`,
  ).bind(JSON.stringify([...new Set(pairs.map(([, subject]) => subject))]))
    .all<{ subject: string; kind: IntelKind; data: string | null; fetchedAt: string | null; checkedAt: string | null; failure: string | null; pendingUntil: string | null }>();
  const wanted = new Set(pairs.map(([kind, subject]) => key(kind, subject)));
  for (const row of rows.results) if (wanted.has(key(row.kind, row.subject))) found.set(key(row.kind, row.subject), { ...row, data: parseData(row.data) });
  return found;
}

export const entryOf = (entries: Map<string, IntelEntry>, kind: IntelKind, subject: string | null) => (subject ? entries.get(key(kind, subject)) ?? null : null);

export const isFresh = (entry: IntelEntry | null, now: number) =>
  entry?.fetchedAt != null && now - Date.parse(entry.fetchedAt) < TTL_MS[entry.kind];

/** Take the lease for one attempt; false when another is already asking. */
export async function claimEntry(env: Env, kind: IntelKind, subject: string, now: number): Promise<boolean> {
  const at = new Date(now).toISOString();
  await env.DB.prepare("INSERT OR IGNORE INTO ip_intel_cache (subject, kind) VALUES (?, ?)").bind(subject, kind).run();
  const result = await env.DB.prepare(
    "UPDATE ip_intel_cache SET pending_until = ? WHERE subject = ? AND kind = ? AND (pending_until IS NULL OR pending_until < ?)",
  ).bind(new Date(now + LEASE_MS).toISOString(), subject, kind, at).run();
  return (result.meta?.changes ?? 0) === 1;
}

export async function saveAnswer(env: Env, kind: IntelKind, subject: string, data: unknown, now: number): Promise<void> {
  const at = new Date(now).toISOString();
  await env.DB.prepare(
    `INSERT INTO ip_intel_cache (subject, kind, data, fetched_at, checked_at, failure, pending_until) VALUES (?, ?, ?, ?, ?, NULL, NULL)
     ON CONFLICT (subject, kind) DO UPDATE SET data = excluded.data, fetched_at = excluded.fetched_at,
       checked_at = excluded.checked_at, failure = NULL, pending_until = NULL`,
  ).bind(subject, kind, JSON.stringify(data), at, at).run();
}

export async function saveFailure(env: Env, kind: IntelKind, subject: string, failure: SourceFailure | "budget" | "backoff", now: number): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO ip_intel_cache (subject, kind, checked_at, failure) VALUES (?, ?, ?, ?)
     ON CONFLICT (subject, kind) DO UPDATE SET checked_at = excluded.checked_at, failure = excluded.failure, pending_until = NULL`,
  ).bind(subject, kind, new Date(now).toISOString(), failure).run();
}

export async function backoffUntil(env: Env, now: number): Promise<number | null> {
  const row = await env.DB.prepare("SELECT until FROM ip_intel_backoff WHERE id = 1").first<{ until: string }>();
  const until = row ? Date.parse(row.until) : NaN;
  return Number.isFinite(until) && until > now ? until : null;
}

/** One more failure in a row: a minute, then two, four... up to an hour, or what the service asked for. */
export async function noteBackoff(env: Env, reason: SourceFailure, retryAfter: number | undefined, now: number): Promise<void> {
  const row = await env.DB.prepare("SELECT failures FROM ip_intel_backoff WHERE id = 1").first<{ failures: number }>();
  const failures = Math.min((row?.failures ?? 0) + 1, 10);
  const wait = Math.min(Math.max(60_000 * 2 ** (failures - 1), (retryAfter ?? 0) * 1000), HOUR);
  await env.DB.prepare(
    `INSERT INTO ip_intel_backoff (id, failures, until, reason) VALUES (1, ?, ?, ?)
     ON CONFLICT (id) DO UPDATE SET failures = excluded.failures, until = excluded.until, reason = excluded.reason`,
  ).bind(failures, new Date(now + wait).toISOString(), reason).run();
}

export async function clearBackoff(env: Env): Promise<void> {
  await env.DB.prepare("DELETE FROM ip_intel_backoff WHERE id = 1").run();
}

export async function saveEdge(env: Env, loginId: string, ip: string, edge: unknown, now: number): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO login_ip_snapshots (login_id, ip, edge, created_at) VALUES (?, ?, ?, ?)
     ON CONFLICT (login_id) DO UPDATE SET edge = excluded.edge`,
  ).bind(loginId, ip, JSON.stringify(edge), new Date(now).toISOString()).run();
}

export async function saveSnapshot(env: Env, loginId: string, ip: string, snapshot: unknown, knownAt: string, now: number): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO login_ip_snapshots (login_id, ip, snapshot, known_at, created_at) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT (login_id) DO UPDATE SET snapshot = excluded.snapshot, known_at = excluded.known_at`,
  ).bind(loginId, ip, JSON.stringify(snapshot), knownAt, new Date(now).toISOString()).run();
}

/**
 * The same 180 days as the sign-in history. An address no sign-in names any more is forgotten, and
 * with it a network no remaining address belongs to.
 */
export async function cleanupIpIntel(env: Env, now = new Date()): Promise<void> {
  const tables = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('ip_intel_cache', 'login_ip_snapshots', 'login_history')",
  ).all<{ name: string }>();
  const present = new Set(tables.results.map((row) => row.name));
  if (!present.has("login_history")) return;
  const cutoff = loginHistoryCutoff(now);
  const statements: D1PreparedStatement[] = [];
  if (present.has("login_ip_snapshots")) {
    statements.push(env.DB.prepare(
      "DELETE FROM login_ip_snapshots WHERE created_at < ? OR login_id NOT IN (SELECT id FROM login_history)",
    ).bind(cutoff));
  }
  if (present.has("ip_intel_cache")) {
    statements.push(
      env.DB.prepare(
        `DELETE FROM ip_intel_cache WHERE subject NOT LIKE 'AS%' AND (
           COALESCE(fetched_at, checked_at, '') < ? OR subject NOT IN (SELECT ip FROM login_history WHERE ip IS NOT NULL))`,
      ).bind(cutoff),
      env.DB.prepare(
        `DELETE FROM ip_intel_cache WHERE subject LIKE 'AS%' AND (
           COALESCE(fetched_at, checked_at, '') < ? OR subject NOT IN (
             SELECT 'AS' || json_extract(data, '$.asn') FROM ip_intel_cache WHERE kind = 'lookup' AND json_valid(data) AND json_extract(data, '$.asn') IS NOT NULL))`,
      ).bind(cutoff),
    );
  }
  if (statements.length) await env.DB.batch(statements);
}
