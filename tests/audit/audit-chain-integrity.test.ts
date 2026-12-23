/**
 * Audit tamper-evidence regressions (docs/security/audit-backup.md):
 *  - verification walks the whole log in pages and never reports an
 *    incomplete pass as verified (it used to stop silently at 50,000 rows);
 *  - keyed checkpoints catch a sealed row rewritten with a recomputed
 *    (unkeyed) content hash, a truncated tail, a rewritten checkpoint table
 *    and a rewritten R2 export;
 *  - abandoned `started` rows are finalized by the scheduled sweep so the
 *    backup watermark and checkpoint sealing move past them.
 *
 * `bun test tests/audit/audit-chain-integrity.test.ts`
 */

import { describe, expect, test } from "bun:test";
import { TestD1 } from "../helpers/test-d1";
import { ensureApplicationTables } from "../../src/db/schema";
import {
  auditContentHash,
  finalizeAbandonedAuditEvents,
  insertAuditEvent,
  verifyAuditEventChain,
  type AuditEvent,
} from "../../src/audit/store";
import { AUDIT_CHECKPOINT_LATEST, checkpointMac, sealAuditCheckpoints } from "../../src/audit/checkpoints";
import { AUDIT_BACKUP_PREFIX, backupAuditEvents, verifyAuditBackup } from "../../src/audit/backup";
import worker from "../../src/index";

const SECRET = "audit-chain-secret-0123456789abcdef-0123456789";

class FakeR2Bucket {
  readonly store = new Map<string, string>();
  async get(key: string) {
    const value = this.store.get(key);
    return value === undefined ? null : { text: async () => value };
  }
  async put(key: string, value: string) {
    this.store.set(key, value);
  }
  async list(options: { prefix: string }) {
    return { objects: [...this.store.keys()].filter((key) => key.startsWith(options.prefix)).map((key) => ({ key })), truncated: false };
  }
}

async function setup(withBucket = false) {
  const db = new TestD1();
  const bucket = new FakeR2Bucket();
  const env = { DB: db, AUTH_SECRET: SECRET, ...(withBucket ? { AUDIT_BACKUP: bucket } : {}) } as never;
  await ensureApplicationTables(env);
  return { db, bucket, env };
}

async function seed(env: never, count: number, outcome: "success" | "started" = "success", prefix = "row") {
  for (let i = 0; i < count; i += 1) {
    await insertAuditEvent(env, {
      id: `${prefix}-${crypto.randomUUID()}`, actor_user_id: "actor", target_user_id: null,
      event_type: "test.event", outcome, request_path: "/test",
    });
  }
}

/** What someone with D1 write access but no Worker secret can do: rewrite a row and its unkeyed hash. */
async function rewriteRow(db: TestD1, logPos: number, actor: string) {
  const row = await db.prepare(
    `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context,
            COALESCE(hash_version, 1) AS hash_version FROM audit_events WHERE log_pos = ?`,
  ).bind(logPos).first<AuditEvent & { hash_version: number; event_context: string | null }>();
  const forged = { ...row!, actor_user_id: actor, event_context: row!.event_context ? JSON.parse(row!.event_context) : null };
  const hash = await auditContentHash(forged, row!.hash_version);
  await db.prepare("UPDATE audit_events SET actor_user_id = ?, content_hash = ? WHERE log_pos = ?").bind(actor, hash, logPos).run();
}

describe("paginated chain verification", () => {
  test("walks every page and finds a modification past the first page", async () => {
    const { db, env } = await setup();
    await seed(env, 25);
    const clean = await verifyAuditEventChain(env, { pageSize: 4 });
    expect(clean).toMatchObject({ verified: true, complete: true, entries: 25, totalEntries: 25, checkedThrough: 25, nextAfter: null, firstProblem: null });
    await db.prepare("UPDATE audit_events SET actor_user_id = 'mallory' WHERE log_pos = 23").run();
    const tampered = await verifyAuditEventChain(env, { pageSize: 4 });
    expect(tampered.verified).toBe(false);
    expect(tampered.firstProblem).toBe("entry at log position 23 has a modified content hash");
  });

  test("an incomplete pass is never verified and can be continued", async () => {
    const { env } = await setup();
    await seed(env, 25);
    const first = await verifyAuditEventChain(env, { pageSize: 4, maxRows: 10 });
    expect(first).toMatchObject({ verified: false, complete: false, entries: 10, checkedThrough: 10, nextAfter: 10 });
    expect(first.firstProblem).toContain("stopped after log position 10");
    const rest = await verifyAuditEventChain(env, { pageSize: 4, after: 10 });
    expect(rest).toMatchObject({ verified: true, complete: true, entries: 15, checkedFrom: 10, checkedThrough: 25 });
    // A budget that ends exactly at the end of the log is still a complete pass.
    expect(await verifyAuditEventChain(env, { pageSize: 5, maxRows: 25 })).toMatchObject({ verified: true, complete: true, entries: 25 });
  });

  test("a time budget stops the pass instead of reporting success", async () => {
    const { env } = await setup();
    await seed(env, 5);
    const result = await verifyAuditEventChain(env, { pageSize: 1, budgetMs: -1 });
    expect(result).toMatchObject({ verified: false, complete: false, entries: 0, nextAfter: 0 });
  });
});

describe("keyed checkpoints", () => {
  test("a rewritten row with a recomputed content hash passes the unkeyed check but not the checkpoint", async () => {
    const { db, env } = await setup();
    await seed(env, 6);
    // Without a checkpoint the rewrite is invisible: that is the vulnerability.
    await rewriteRow(db, 2, "mallory");
    expect((await verifyAuditEventChain(env)).verified).toBe(true);

    const fresh = await setup();
    await seed(fresh.env, 6);
    expect(await sealAuditCheckpoints(fresh.env, Date.now())).toMatchObject({ sealed: 1, sealedThrough: 6, problem: null });
    expect(await verifyAuditEventChain(fresh.env)).toMatchObject({ verified: true, sealedThrough: 6, unsealedEntries: 0, checkpoints: 1 });
    await rewriteRow(fresh.db, 2, "mallory");
    const result = await verifyAuditEventChain(fresh.env, { pageSize: 2 });
    expect(result.verified).toBe(false);
    expect(result.firstProblem).toBe("entries sealed by audit checkpoint 1 (log positions 1-6) were modified");
  });

  test("truncating sealed rows is detected", async () => {
    const { db, env } = await setup();
    await seed(env, 5);
    await sealAuditCheckpoints(env, Date.now());
    await db.prepare("DELETE FROM audit_events WHERE log_pos >= 4").run();
    const result = await verifyAuditEventChain(env);
    expect(result.verified).toBe(false);
    expect(result.firstProblem).toBe("the log ends at position 3 but checkpoints sealed it through position 5");
  });

  test("a checkpoint forged without the key, or removed from the middle, is detected", async () => {
    const { db, env } = await setup();
    await seed(env, 3);
    await sealAuditCheckpoints(env, Date.now());
    await seed(env, 3);
    await sealAuditCheckpoints(env, Date.now());
    await seed(env, 2);
    await sealAuditCheckpoints(env, Date.now());
    expect((await verifyAuditEventChain(env)).verified).toBe(true);

    await rewriteRow(db, 5, "mallory");
    const row = await db.prepare("SELECT * FROM audit_checkpoints WHERE seq = 2").first<Record<string, unknown>>();
    // Re-sign with a key derived from the wrong secret.
    const { auditChainKey } = await import("../../src/audit/checkpoints");
    const wrongKey = (await auditChainKey({ AUTH_SECRET: "not-the-real-secret-0123456789abcdef" } as never))!;
    const ranged = await db.prepare("SELECT log_pos, content_hash FROM audit_events WHERE log_pos BETWEEN 4 AND 6 ORDER BY log_pos").all<{ log_pos: number; content_hash: string }>();
    const digest = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256",
      new TextEncoder().encode(ranged.results.map((r) => `${r.log_pos}:${r.content_hash}\n`).join(""))))));
    const forged = { ...(row as never as { seq: number; start_pos: number; end_pos: number; prev_mac: string | null; created_at: string }), range_hash: digest };
    await db.prepare("UPDATE audit_checkpoints SET range_hash = ?, mac = ? WHERE seq = 2").bind(digest, await checkpointMac(wrongKey, forged)).run();
    expect((await verifyAuditEventChain(env)).firstProblem).toBe("audit checkpoint 2 has an invalid signature");

    await db.prepare("DELETE FROM audit_checkpoints WHERE seq = 2").run();
    expect((await verifyAuditEventChain(env)).firstProblem).toBe("audit checkpoint 2 is missing");
  });

  test("the R2 copy exposes a truncated log and checkpoint table", async () => {
    const { db, env, bucket } = await setup(true);
    await seed(env, 4);
    await sealAuditCheckpoints(env, Date.now());
    await seed(env, 4);
    expect(await sealAuditCheckpoints(env, Date.now())).toMatchObject({ sealed: 1, anchored: true, sealedThrough: 8 });
    expect(JSON.parse(bucket.store.get(AUDIT_CHECKPOINT_LATEST)!)).toMatchObject({ seq: 2, end_pos: 8 });
    expect(await verifyAuditEventChain(env)).toMatchObject({ verified: true, anchor: "matched" });

    // Drop the newest rows and the checkpoint that sealed them: D1 alone now looks consistent.
    await db.prepare("DELETE FROM audit_events WHERE log_pos > 4").run();
    await db.prepare("DELETE FROM audit_checkpoints WHERE seq = 2").run();
    const result = await verifyAuditEventChain(env);
    expect(result).toMatchObject({ verified: false, anchor: "mismatch" });
    expect(result.firstProblem).toContain("audit checkpoint 2 (sealed through log position 8) is recorded in the backup bucket");
  });

  test("sealing refuses to bless a tampered row or a gap and stops at an open event", async () => {
    const { db, env } = await setup();
    await seed(env, 2);
    await seed(env, 1, "started", "open");
    await seed(env, 2);
    expect(await sealAuditCheckpoints(env, Date.now())).toMatchObject({ sealed: 1, sealedThrough: 2, problem: null });

    const tampered = await setup();
    await seed(tampered.env, 4);
    await tampered.db.prepare("UPDATE audit_events SET request_path = '/forged' WHERE log_pos = 3").run();
    const refused = await sealAuditCheckpoints(tampered.env, Date.now());
    expect(refused.problem).toBe("entry at log position 3 has a modified content hash; refusing to seal");
    // Rows before the tampered one are still sealed; the forged row is not.
    expect(refused.sealedThrough).toBe(2);

    const gap = await setup();
    await seed(gap.env, 4);
    await gap.db.prepare("DELETE FROM audit_events WHERE log_pos = 2").run();
    expect((await sealAuditCheckpoints(gap.env, Date.now())).problem).toBe("log positions are not contiguous at 3; refusing to seal");
    void db;
  });

  test("two sealers racing cannot fork the chain", async () => {
    const { db, env } = await setup();
    await seed(env, 3);
    const results = await Promise.allSettled([sealAuditCheckpoints(env, Date.now()), sealAuditCheckpoints(env, Date.now())]);
    expect(results.filter((result) => result.status === "fulfilled").length).toBeGreaterThanOrEqual(1);
    const rows = await db.prepare("SELECT seq FROM audit_checkpoints").all<{ seq: number }>();
    expect(rows.results).toEqual([{ seq: 1 }]);
    expect((await verifyAuditEventChain(env)).verified).toBe(true);
  });

  test("the R2 export is checked against the checkpoints without D1", async () => {
    const { env, bucket } = await setup(true);
    await seed(env, 5);
    await sealAuditCheckpoints(env, Date.now());
    await backupAuditEvents(env, Date.parse("2026-12-20T04:17:00Z"));
    expect(await verifyAuditBackup(env)).toMatchObject({ verified: true, checkpoints: 1, checkpointsVerifiedThrough: 5 });

    // Rewrite an exported row and recompute its unkeyed content hash.
    const key = `${AUDIT_BACKUP_PREFIX}2026-12-20.jsonl`;
    const lines = bucket.store.get(key)!.trim().split("\n").map((line) => JSON.parse(line));
    lines[1].actor_user_id = "mallory";
    lines[1].content_hash = await auditContentHash(lines[1], lines[1].hash_version);
    bucket.store.set(key, `${lines.map((line) => JSON.stringify(line)).join("\n")}\n`);
    const result = await verifyAuditBackup(env);
    expect(result.verified).toBe(false);
    expect(result.firstProblem).toBe("rows sealed by checkpoint 1 (log positions 1-5) were modified in the backup");
  });
});

describe("abandoned started events", () => {
  test("the sweep finalizes stale rows with a recomputed hash and leaves fresh ones", async () => {
    const { db, env } = await setup(true);
    await seed(env, 1);
    await insertAuditEvent(env, { id: "stuck", actor_user_id: "actor", target_user_id: null, event_type: "test.stuck", outcome: "started", request_path: "/stuck" });
    await seed(env, 2);
    const now = Date.now();
    // Before the fix the export stopped at the stuck row forever.
    expect(await backupAuditEvents(env, now)).toMatchObject({ exported: 1, watermark: 1 });

    expect(await finalizeAbandonedAuditEvents(env, now)).toEqual({ finalized: 0 });
    expect(await finalizeAbandonedAuditEvents(env, now + 16 * 60_000)).toEqual({ finalized: 1 });
    const row = await db.prepare("SELECT outcome, event_context FROM audit_events WHERE id = 'stuck'").first<{ outcome: string; event_context: string }>();
    expect(row!.outcome).toBe("failure");
    expect(JSON.parse(row!.event_context)).toMatchObject({ finalization: "abandoned" });
    expect((await verifyAuditEventChain(env)).verified).toBe(true);
    expect(await backupAuditEvents(env, now)).toMatchObject({ exported: 3, watermark: 4 });
    expect((await verifyAuditBackup(env)).verified).toBe(true);
  });

  test("the scheduled job sweeps, seals and exports in one run", async () => {
    const { db, env, bucket } = await setup(true);
    await insertAuditEvent(env, { id: "stuck", actor_user_id: null, target_user_id: null, event_type: "test.stuck", outcome: "started", request_path: "/stuck" });
    await seed(env, 2);
    const scheduledTime = Date.now() + 20 * 60_000;
    await worker.scheduled({ scheduledTime, cron: "17 4 * * *", noRetry() {} } as ScheduledController, env, {} as ExecutionContext);
    expect((await db.prepare("SELECT outcome FROM audit_events WHERE id = 'stuck'").first<{ outcome: string }>())!.outcome).toBe("failure");
    expect((await db.prepare("SELECT end_pos FROM audit_checkpoints WHERE seq = 1").first<{ end_pos: number }>())!.end_pos).toBe(3);
    expect((await db.prepare("SELECT log_pos FROM audit_backup_state WHERE id = 1").first<{ log_pos: number }>())!.log_pos).toBe(3);
    expect(bucket.store.has(AUDIT_CHECKPOINT_LATEST)).toBe(true);
    expect(await verifyAuditBackup(env)).toMatchObject({ verified: true, checkpointsVerifiedThrough: 3 });
  });
});
