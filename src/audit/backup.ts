/**
 * Independent audit backup (QST-1794159222-jq6 decision): the one-year
 * tamper-evident audit log in D1 additionally export-streams positioned rows
 * into a dated R2 object, keyed by the contiguous log position watermark, so a
 * compromised or lost D1 database still leaves an operator-recoverable copy
 * with the same hash chain. The export is idempotent per log position (the
 * watermark advances only after the object write succeeds) and fails safe:
 * every audit feature runs without the configured R2 binding.
 *
 * Restoration: each dated object is a UTF-8 JSON Lines stream; re-walking the
 * rows through verifyAuditEventChain against a restored table reproduces the
 * tamper evidence exactly. Manifest lines are checkpoints, not audit rows.
 * The keyed checkpoints (src/audit/checkpoints.ts) live beside the rows under
 * audit-checkpoints/, so the export can be checked against them without D1.
 */

import type { Env } from "../env";
import { auditContentHash } from "../audit/store";
import {
  AUDIT_CHECKPOINT_LATEST,
  AUDIT_CHECKPOINT_PREFIX,
  AuditRangeHasher,
  auditChainKey,
  checkpointChainProblem,
  type AuditCheckpoint,
} from "./checkpoints";
import { eventContextFromRow } from "../policies/event-matcher";

export const AUDIT_BACKUP_PREFIX = "audit-backup/";

interface AuditBackupRow {
  log_pos: number;
}

interface AuditBackupPayload {
  id: string;
  occurred_at: string;
  actor_user_id: string | null;
  target_user_id: string | null;
  event_type: string;
  outcome: string;
  request_path: string;
  log_pos: number;
  content_hash: string | null;
  hash_version?: number | null;
  client_ip?: string | null;
  event_context?: Record<string, unknown> | null;
}

function dayKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/** Load the contiguous log position already exported (0 = none). */
async function loadWatermark(env: Env): Promise<number> {
  const row = await env.DB.prepare(
    "SELECT log_pos FROM audit_backup_state WHERE id = 1",
  ).first<{ log_pos: number }>();
  return row?.log_pos ?? 0;
}

/** Advance the watermark; one statement, watermark only moves forward. */
async function saveWatermark(env: Env, logPos: number): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO audit_backup_state (id, log_pos, updated_at) VALUES (1, ?, ?)
     ON CONFLICT (id) DO UPDATE SET log_pos = MAX(log_pos, excluded.log_pos), updated_at = excluded.updated_at`,
  ).bind(logPos, new Date().toISOString()).run();
}

async function readObjectText(bucket: R2Bucket, key: string): Promise<string> {
  const object = await bucket.get(key);
  return object ? await object.text() : "";
}

export interface AuditBackupResult {
  exported: number;
  watermark: number;
  backup: boolean;
}

/**
 * Append every audit row newer than the watermark into the dated object for
 * "today" (UTC). A batch larger than the object-size guard is written in
 * slices; the watermark advances only after a full successful write, so a
 * failure mid-way replays the same positions next time.
 */
export async function backupAuditEvents(env: Env, atMs: number, maxBatch = 5000): Promise<AuditBackupResult> {
  if (!env.AUDIT_BACKUP) return { exported: 0, watermark: await loadWatermark(env), backup: false };
  const watermark = await loadWatermark(env);
  const rows = await env.DB.prepare(
    `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, log_pos,
            content_hash, client_ip, event_context, COALESCE(hash_version, 1) AS hash_version
     FROM audit_events WHERE log_pos > ? ORDER BY log_pos ASC LIMIT ?`,
  ).bind(watermark, maxBatch).all<AuditBackupPayload & AuditBackupRow>();
  // Finalization mutates started rows in place; never advance past one.
  const pendingIndex = rows.results.findIndex((row) => row.outcome !== "success" && row.outcome !== "failure");
  const finalized = pendingIndex < 0 ? rows.results : rows.results.slice(0, pendingIndex);
  if (finalized.length === 0) return { exported: 0, watermark, backup: true };

  const key = `${AUDIT_BACKUP_PREFIX}${dayKey(atMs)}.jsonl`;
  const bucket = env.AUDIT_BACKUP;
  const exported = finalized.length;
  const nextWatermark = finalized[finalized.length - 1]!.log_pos;
  const payload = finalized
    .map((row) => JSON.stringify({
      id: row.id, occurred_at: row.occurred_at, actor_user_id: row.actor_user_id,
      target_user_id: row.target_user_id, event_type: row.event_type,
      outcome: row.outcome, request_path: row.request_path,
      log_pos: row.log_pos, content_hash: row.content_hash,
      client_ip: row.client_ip ?? null,
      event_context: typeof row.event_context === "string"
        ? eventContextFromRow(row.event_context) : row.event_context ?? null,
      hash_version: row.hash_version ?? 2,
    }))
    .join("\n");

  // Appends are not transactional in R2: read-modify-write under a keyed
  // object. A concurrent scheduler is a no-op in practice (single instance);
  // the watermark check keeps repeated runs idempotent.
  const existing = await readObjectText(bucket, key);
  const existingRows = existing.split("\n").filter((line) => {
    if (!line.trim()) return false;
    try { return JSON.parse(line).type !== "audit-backup-manifest"; } catch { return true; }
  }).length;
  const manifest = JSON.stringify({ type: "audit-backup-manifest", rowCount: existingRows + exported, lastLogPos: nextWatermark });
  const body = existing ? `${existing.replace(/\n$/, "")}\n${payload}\n${manifest}\n` : `${payload}\n${manifest}\n`;
  await bucket.put(key, body, {
    customMetadata: { lastLogPos: String(nextWatermark) },
  });
  await saveWatermark(env, nextWatermark);
  return { exported, watermark: nextWatermark, backup: true };
}

export interface AuditRestoreVerification {
  rows: number;
  verified: boolean;
  firstProblem: string | null;
  manifest: "present" | "absent";
  lastLogPos: number;
  /** Keyed checkpoints found in the bucket, and the last position whose range matched them. */
  checkpoints: number;
  checkpointsVerifiedThrough: number;
}

async function loadBucketCheckpoints(bucket: R2Bucket): Promise<{ checkpoints: AuditCheckpoint[]; latest: AuditCheckpoint | null; problem: string | null }> {
  const keys: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await bucket.list({ prefix: AUDIT_CHECKPOINT_PREFIX, cursor });
    keys.push(...page.objects.map((object) => object.key));
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  const checkpoints: AuditCheckpoint[] = [];
  let latest: AuditCheckpoint | null = null;
  for (const key of keys.sort()) {
    try {
      const value = JSON.parse(await readObjectText(bucket, key)) as AuditCheckpoint;
      if (key === AUDIT_CHECKPOINT_LATEST) latest = value;
      else checkpoints.push(value);
    } catch {
      return { checkpoints, latest, problem: `checkpoint object ${key} is malformed` };
    }
  }
  return { checkpoints, latest, problem: null };
}

/**
 * Sanity-check an R2 export: walk the restored rows and re-verify the content
 * hashes without touching D1 (the chain lives in the row data itself). Used
 * after a restore drill or spot check.
 */
export async function verifyAuditBackup(env: Env): Promise<AuditRestoreVerification> {
  if (!env.AUDIT_BACKUP) return { rows: 0, verified: false, firstProblem: "AUDIT_BACKUP binding is not configured", manifest: "absent", lastLogPos: 0, checkpoints: 0, checkpointsVerifiedThrough: 0 };
  const bucket = env.AUDIT_BACKUP;
  // Without the key a rewritten export could carry recomputed content hashes;
  // the checkpoints are what make a rewrite of sealed rows visible.
  const sealed = await loadBucketCheckpoints(bucket);
  let checkpointProblem = sealed.problem ?? await checkpointChainProblem(await auditChainKey(env), sealed.checkpoints);
  const newest = sealed.checkpoints.at(-1);
  if (checkpointProblem === null && sealed.latest && (!newest || newest.seq < sealed.latest.seq || (newest.seq === sealed.latest.seq && newest.mac !== sealed.latest.mac))) {
    checkpointProblem = `checkpoint ${sealed.latest.seq} named as the latest is missing from the checkpoint objects`;
  }
  let checkpointIndex = 0;
  let hasher: AuditRangeHasher | null = null;
  let checkpointsVerifiedThrough = 0;
  const objects: Array<{ key: string }> = [];
  let cursor: string | undefined;
  do {
    const page = await bucket.list({ prefix: AUDIT_BACKUP_PREFIX, cursor });
    objects.push(...page.objects);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  objects.sort((a, b) => a.key.localeCompare(b.key));
  let rows = 0;
  let previousPos = 0;
  let firstProblem: string | null = null;
  let allHaveManifest = objects.length > 0;
  for (const object of objects) {
    const text = await readObjectText(bucket, object.key);
    if (text.length === 0) {
      firstProblem ??= `object ${object.key} is empty or missing`;
      allHaveManifest = false;
      continue;
    }
    let objectRows = 0;
    let lastWasManifest = false;
    for (const line of text.split("\n")) {
      if (line.trim().length === 0) continue;
      let row: AuditBackupPayload & { type?: string; rowCount?: number; lastLogPos?: number };
      try {
        row = JSON.parse(line);
        if (!row || typeof row !== "object" || Array.isArray(row)) throw new Error("Invalid row");
      } catch {
        if (firstProblem === null) firstProblem = `object ${object.key} has a malformed line`;
        rows += 1;
        lastWasManifest = false;
        continue;
      }
      if (row.type === "audit-backup-manifest") {
        if (row.rowCount !== objectRows || row.lastLogPos !== previousPos || objectRows === 0) {
          firstProblem ??= `object ${object.key} has an invalid manifest`;
        }
        lastWasManifest = true;
        continue;
      }
      lastWasManifest = false;
      objectRows += 1;
      rows += 1;
      if (typeof row.content_hash !== "string" || !row.content_hash) {
        firstProblem ??= `row at log position ${row.log_pos} in ${object.key} is missing its content hash`;
        continue;
      }
      // The restored chain re-verifies with the same versioned canonical form
      // the audit store writes (v2 covers the client IP and event context).
      const expected = await auditContentHash({
        id: row.id,
        occurred_at: row.occurred_at,
        actor_user_id: row.actor_user_id,
        target_user_id: row.target_user_id,
        event_type: row.event_type,
        outcome: row.outcome as never,
        request_path: row.request_path,
        client_ip: row.client_ip ?? null,
        event_context: row.event_context ?? null,
      }, row.hash_version ?? 2);
      if (expected !== row.content_hash && firstProblem === null) {
        firstProblem = `row at log position ${row.log_pos} in ${object.key} fails its content hash`;
        continue;
      }
      if (row.log_pos !== previousPos + 1 && firstProblem === null) {
        firstProblem = `positions are not contiguous at ${row.log_pos} in ${object.key}`;
      }
      const checkpoint = sealed.checkpoints[checkpointIndex];
      if (checkpointProblem === null && checkpoint) {
        if (row.log_pos === checkpoint.start_pos) hasher = new AuditRangeHasher();
        if (hasher) {
          hasher.add(row.log_pos, row.content_hash);
          if (row.log_pos === checkpoint.end_pos) {
            if ((await hasher.digest()) !== checkpoint.range_hash) {
              checkpointProblem = `rows sealed by checkpoint ${checkpoint.seq} (log positions ${checkpoint.start_pos}-${checkpoint.end_pos}) were modified in the backup`;
            } else {
              checkpointsVerifiedThrough = checkpoint.end_pos;
            }
            hasher = null;
            checkpointIndex += 1;
          }
        }
      }
      previousPos = row.log_pos > previousPos ? row.log_pos : previousPos;
    }
    if (!lastWasManifest) allHaveManifest = false;
  }
  if (rows === 0) firstProblem ??= "backup contains no audit rows";
  firstProblem ??= checkpointProblem;
  return {
    rows, verified: firstProblem === null, firstProblem, manifest: allHaveManifest ? "present" : "absent", lastLogPos: previousPos,
    checkpoints: sealed.checkpoints.length, checkpointsVerifiedThrough,
  };
}
