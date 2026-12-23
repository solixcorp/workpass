/**
 * Keyed checkpoints over the audit log (docs/security/audit-backup.md).
 *
 * The per-row content hash is an unkeyed SHA-256, so anyone who can write to
 * D1 can rewrite a row and recompute its hash, or drop the tail of the log.
 * The scheduled job therefore seals each new contiguous range of finalized
 * rows with an HMAC whose key lives outside D1 (derived from the Worker
 * secret). Each checkpoint binds its range digest to the previous
 * checkpoint's MAC, and the newest one is also written to the R2 backup
 * bucket, so rewriting a sealed row, deleting sealed rows, or truncating the
 * checkpoint table is detectable without trusting D1.
 *
 * Why checkpoints rather than an HMAC per row: SQLite cannot compute an HMAC,
 * so a per-row chain would need a read-then-insert round trip that two
 * concurrent writers could fork (or a retry loop on the hot audit-write
 * path), and rows are finalized in place after insert, which would change a
 * chained hash after its successor was written. Sealing runs only in the
 * single scheduled worker and only over finalized rows (which the store
 * never updates again), and the D1 primary key on `seq` rejects a second
 * sealer racing for the same checkpoint.
 */

import type { Env } from "../env";
import { auditContentHash } from "./store";

export const AUDIT_CHECKPOINT_PREFIX = "audit-checkpoints/";
export const AUDIT_CHECKPOINT_LATEST = `${AUDIT_CHECKPOINT_PREFIX}latest.json`;
const KEY_LABEL = "workpass-audit-chain-v1";
const MAC_LABEL = "workpass-audit-checkpoint-v1";

export interface AuditCheckpoint {
  seq: number;
  start_pos: number;
  end_pos: number;
  range_hash: string;
  prev_mac: string | null;
  created_at: string;
  mac: string;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * The checkpoint key, derived with a fixed label so it never doubles as a
 * session or token key. AUDIT_CHAIN_SECRET lets an operator rotate
 * AUTH_SECRET without orphaning existing checkpoints.
 */
export async function auditChainKey(env: Env): Promise<CryptoKey | null> {
  const secret = env.AUDIT_CHAIN_SECRET || env.AUTH_SECRET;
  if (!secret) return null;
  const encoder = new TextEncoder();
  const root = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const derived = await crypto.subtle.sign("HMAC", root, encoder.encode(KEY_LABEL));
  return await crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

/** Order-sensitive digest of (position, content hash) pairs for one range. */
export class AuditRangeHasher {
  private parts: string[] = [];

  add(logPos: number, contentHash: string | null): void {
    this.parts.push(`${logPos}:${contentHash ?? ""}\n`);
  }

  get size(): number {
    return this.parts.length;
  }

  async digest(): Promise<string> {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(this.parts.join("")));
    return toBase64(new Uint8Array(bytes));
  }
}

function macInput(checkpoint: Omit<AuditCheckpoint, "mac">): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([
    MAC_LABEL,
    checkpoint.seq,
    checkpoint.start_pos,
    checkpoint.end_pos,
    checkpoint.range_hash,
    checkpoint.prev_mac,
    checkpoint.created_at,
  ]));
}

export async function checkpointMac(key: CryptoKey, checkpoint: Omit<AuditCheckpoint, "mac">): Promise<string> {
  return toBase64(new Uint8Array(await crypto.subtle.sign("HMAC", key, macInput(checkpoint) as BufferSource)));
}

export async function checkpointMacValid(key: CryptoKey, checkpoint: AuditCheckpoint): Promise<boolean> {
  let signature: Uint8Array;
  try {
    signature = Uint8Array.from(atob(checkpoint.mac), (char) => char.charCodeAt(0));
  } catch {
    return false;
  }
  // crypto.subtle.verify compares in constant time.
  return await crypto.subtle.verify("HMAC", key, signature as BufferSource, macInput(checkpoint) as BufferSource);
}

/** Every checkpoint in sequence order; an un-migrated database has none. */
export async function loadAuditCheckpoints(env: Env): Promise<AuditCheckpoint[]> {
  try {
    const rows = await env.DB.prepare(
      "SELECT seq, start_pos, end_pos, range_hash, prev_mac, created_at, mac FROM audit_checkpoints ORDER BY seq ASC",
    ).all<AuditCheckpoint>();
    return rows.results;
  } catch {
    return [];
  }
}

/**
 * Walk the checkpoint chain itself: contiguous sequence numbers and ranges,
 * each linked to its predecessor's MAC, each MAC valid. Returns the first
 * problem, or null.
 */
export async function checkpointChainProblem(key: CryptoKey | null, checkpoints: AuditCheckpoint[]): Promise<string | null> {
  if (checkpoints.length === 0) return null;
  if (!key) return "audit checkpoints exist but the checkpoint key (AUTH_SECRET) is not configured";
  let previous: AuditCheckpoint | null = null;
  for (const checkpoint of checkpoints) {
    const expectedSeq = previous ? previous.seq + 1 : 1;
    const expectedStart = previous ? previous.end_pos + 1 : 1;
    if (checkpoint.seq !== expectedSeq) return `audit checkpoint ${expectedSeq} is missing`;
    if (checkpoint.start_pos !== expectedStart || checkpoint.end_pos < checkpoint.start_pos) {
      return `audit checkpoint ${checkpoint.seq} does not continue from the previous range`;
    }
    if ((checkpoint.prev_mac ?? null) !== (previous?.mac ?? null)) {
      return `audit checkpoint ${checkpoint.seq} is not linked to checkpoint ${expectedSeq - 1}`;
    }
    if (!(await checkpointMacValid(key, checkpoint))) return `audit checkpoint ${checkpoint.seq} has an invalid signature`;
    previous = checkpoint;
  }
  return null;
}

export type CheckpointAnchor = "matched" | "absent" | "not_configured" | "unavailable" | "mismatch";

/**
 * The newest checkpoint as recorded in R2, which a D1-only attacker cannot
 * rewrite: D1 must still hold exactly that checkpoint (it may hold newer
 * ones the R2 copy has not caught up with yet).
 */
export async function checkpointAnchor(
  env: Env,
  key: CryptoKey | null,
  checkpoints: AuditCheckpoint[],
): Promise<{ anchor: CheckpointAnchor; problem: string | null; anchoredThrough: number }> {
  if (!env.AUDIT_BACKUP) return { anchor: "not_configured", problem: null, anchoredThrough: 0 };
  let recorded: AuditCheckpoint;
  try {
    const object = await env.AUDIT_BACKUP.get(AUDIT_CHECKPOINT_LATEST);
    // Nothing sealed yet, or the first R2 write has not happened.
    if (!object) return { anchor: "absent", problem: null, anchoredThrough: 0 };
    recorded = JSON.parse(await object.text()) as AuditCheckpoint;
  } catch {
    return { anchor: "unavailable", problem: null, anchoredThrough: 0 };
  }
  if (!key || !(await checkpointMacValid(key, recorded).catch(() => false))) {
    return { anchor: "mismatch", problem: "the audit checkpoint stored in the backup bucket has an invalid signature", anchoredThrough: 0 };
  }
  const local = checkpoints.find((checkpoint) => checkpoint.seq === recorded.seq);
  if (!local || local.mac !== recorded.mac || local.end_pos !== recorded.end_pos) {
    return {
      anchor: "mismatch",
      problem: `audit checkpoint ${recorded.seq} (sealed through log position ${recorded.end_pos}) is recorded in the backup bucket but missing or different in the database`,
      anchoredThrough: recorded.end_pos,
    };
  }
  return { anchor: "matched", problem: null, anchoredThrough: recorded.end_pos };
}

export function checkpointObjectKey(seq: number): string {
  return `${AUDIT_CHECKPOINT_PREFIX}${String(seq).padStart(12, "0")}.json`;
}

export interface AuditSealResult {
  sealed: number;
  checkpoints: number;
  sealedThrough: number;
  anchored: boolean;
  problem: string | null;
}

/**
 * Seal every contiguous run of finalized rows after the last checkpoint.
 * Rows are re-verified before they are sealed and sealing stops at a gap, a
 * modified row or a still-open (`started`) row: a checkpoint must never bless
 * a log that has already been tampered with, and started rows are still
 * mutated by their finalization.
 */
export async function sealAuditCheckpoints(
  env: Env,
  atMs: number,
  options: { maxRows?: number; maxBatches?: number } = {},
): Promise<AuditSealResult> {
  const maxRows = options.maxRows ?? 5000;
  const maxBatches = options.maxBatches ?? 20;
  const key = await auditChainKey(env);
  const existing = await loadAuditCheckpoints(env);
  let latest = existing.at(-1) ?? null;
  const result = (problem: string | null, written: number, anchored: boolean): AuditSealResult => ({
    sealed: written, checkpoints: existing.length, sealedThrough: latest?.end_pos ?? 0, anchored, problem,
  });
  if (!key) return result("the checkpoint key (AUTH_SECRET) is not configured", 0, false);
  const chainProblem = await checkpointChainProblem(key, existing);
  if (chainProblem) {
    console.error("Audit checkpoint chain is broken; not sealing", { problem: chainProblem });
    return result(chainProblem, 0, false);
  }

  const written: AuditCheckpoint[] = [];
  let problem: string | null = null;
  for (let batch = 0; batch < maxBatches && problem === null; batch += 1) {
    const start = (latest?.end_pos ?? 0) + 1;
    const rows = await env.DB.prepare(
      `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path,
              log_pos, content_hash, client_ip, event_context, COALESCE(hash_version, 1) AS hash_version
       FROM audit_events WHERE log_pos >= ? ORDER BY log_pos ASC LIMIT ?`,
    ).bind(start, maxRows).all<{
      id: string; occurred_at: string; actor_user_id: string | null; target_user_id: string | null;
      event_type: string; outcome: "started" | "success" | "failure"; request_path: string; log_pos: number;
      content_hash: string | null; client_ip: string | null; event_context: string | null; hash_version: number;
    }>();
    const hasher = new AuditRangeHasher();
    let endPos = start - 1;
    let stopped = false;
    for (const row of rows.results) {
      if (row.log_pos !== endPos + 1) {
        problem = `log positions are not contiguous at ${row.log_pos}; refusing to seal`;
        break;
      }
      if (row.outcome !== "success" && row.outcome !== "failure") { stopped = true; break; }
      const recomputed = await auditContentHash({
        ...row,
        event_context: row.event_context === null ? null : JSON.parse(row.event_context) as Record<string, unknown>,
      }, row.hash_version);
      if (recomputed !== row.content_hash) {
        problem = `entry at log position ${row.log_pos} has a modified content hash; refusing to seal`;
        break;
      }
      hasher.add(row.log_pos, row.content_hash);
      endPos = row.log_pos;
    }
    if (hasher.size === 0) break;
    const unsigned = {
      seq: (latest?.seq ?? 0) + 1,
      start_pos: start,
      end_pos: endPos,
      range_hash: await hasher.digest(),
      prev_mac: latest?.mac ?? null,
      created_at: new Date(atMs).toISOString(),
    };
    const checkpoint: AuditCheckpoint = { ...unsigned, mac: await checkpointMac(key, unsigned) };
    // `seq` is the primary key: a concurrent sealer loses here instead of forking the chain.
    await env.DB.prepare(
      `INSERT INTO audit_checkpoints (seq, start_pos, end_pos, range_hash, prev_mac, created_at, mac)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(checkpoint.seq, checkpoint.start_pos, checkpoint.end_pos, checkpoint.range_hash,
      checkpoint.prev_mac, checkpoint.created_at, checkpoint.mac).run();
    written.push(checkpoint);
    latest = checkpoint;
    if (stopped || rows.results.length < maxRows) break;
  }
  if (problem) console.error("Audit checkpoint sealing stopped", { problem });

  let anchored = false;
  if (env.AUDIT_BACKUP && latest) {
    try {
      for (const checkpoint of written) {
        await env.AUDIT_BACKUP.put(checkpointObjectKey(checkpoint.seq), JSON.stringify(checkpoint));
      }
      // Rewritten every run, so a failed write catches up on the next one.
      await env.AUDIT_BACKUP.put(AUDIT_CHECKPOINT_LATEST, JSON.stringify(latest));
      anchored = true;
    } catch (error) {
      console.error("Audit checkpoint could not be written to the backup bucket", {
        name: error instanceof Error ? error.name : "UnknownError",
      });
    }
  }
  return { ...result(problem, written.length, anchored), checkpoints: existing.length + written.length };
}
