# Independent audit backup (R2)

**Decision (2026-11-10, resolving QST-1794159222-jq6):** the one-year tamper-evident audit
log in D1 additionally exports into a dedicated R2 bucket, because D1 itself is not claimed
immutable and a single store is a single failure surface. The restore path is the same hash
chain: exported rows re-verify with `verifyAuditEventChain` semantics byte-for-byte.

## Export contract

- Scheduled (daily cron, after the abandoned-event sweep and checkpoint sealing)
  `src/audit/backup.ts` reads every
  positioned audit row **newer than the recorded watermark**
  (`audit_backup_state`, contiguous `log_pos`) and appends its canonical JSON to the dated
  UTF-8 JSON-Lines object `audit-backup/<YYYY-MM-DD>.jsonl` of the
  `AUDIT_BACKUP` R2 binding.
- Idempotent: the watermark advances only after the object write succeeds; a failed write
  loses nothing and the next run replays the same positions.
- Fails safe: without the `AUDIT_BACKUP` binding (binding removed, dev environment, or a
  bucket that does not exist) every audit feature runs exactly as before and the export
  reports `backup: false` — the D1 log remains authoritative.
- The exported lines keep `log_pos`, `content_hash` and all chained fields, so verification
  and audit-chain walking do not depend on D1.
- Each appended batch ends with a JSON line of type `audit-backup-manifest`, containing
  the cumulative row count for that object (`rowCount`) and its last position (`lastLogPos`).
  These checkpoint lines are metadata, not audit events.

## Verification

`verifyAuditBackup` walks every dated object, recomputes each entry's SHA-256 chain hash
against the same canonical form used for writes, and checks that log positions stay
contiguous. Missing hashes, empty backups, and inconsistent checkpoints fail verification.
The result reports `manifest: present` only when every object ends with a checkpoint;
legacy objects remain verifiable and report `manifest: absent`. It also reports the archived
`lastLogPos`: compare it with the independently recorded expected watermark (for example,
`audit_backup_state.log_pos` when D1 is trustworthy). A valid checkpoint alone cannot
detect deletion of a whole object or truncation to an earlier valid checkpoint. Any mismatch
reports the first problem. Run it as part of a restore drill or periodically.

## Keyed checkpoints

The per-row `content_hash` is an unkeyed SHA-256 of the row, so on its own it only shows
accidental or naive edits: anyone with D1 write access can rewrite a row and recompute its
hash, or delete the tail of the log. Keyed checkpoints close that gap
(`src/audit/checkpoints.ts`):

- The scheduled run seals every new contiguous range of **finalized** rows after the last
  checkpoint into `audit_checkpoints`: `seq`, `start_pos`, `end_pos`, `range_hash`
  (SHA-256 over `log_pos:content_hash` lines of the range), `prev_mac`, `created_at` and
  `mac = HMAC-SHA256(K, ["workpass-audit-checkpoint-v1", seq, start_pos, end_pos,
  range_hash, prev_mac, created_at])`.
- `K = HMAC-SHA256(AUDIT_CHAIN_SECRET or AUTH_SECRET, "workpass-audit-chain-v1")`. The key
  is a Worker secret and never stored in D1. Set `AUDIT_CHAIN_SECRET` (to the current
  `AUTH_SECRET` value) before rotating `AUTH_SECRET`, or existing checkpoints stop
  verifying.
- Each checkpoint is also written to the backup bucket as
  `audit-checkpoints/<seq>.json`, and the newest one to `audit-checkpoints/latest.json`
  (rewritten every run, so a failed write catches up).
- Sealing re-verifies each row first and stops at a gap or a modified row (it never
  blesses a tampered log) and at a still-open `started` row (its finalization still
  rewrites it).

**Why checkpoints and not an HMAC per row.** SQLite cannot compute an HMAC, so a per-row
chain needs the Worker to read the previous row's chain value and insert in a second step;
two concurrent requests would read the same predecessor and fork the chain unless every
audit write took a conditional-insert retry loop on the hot path. Rows are also finalized
in place after they are inserted (`started` → `success`/`failure`), which would change a
chained value after its successor was written. Checkpoints are written only by the
scheduled job, only over rows the store never updates again (`updateAuditEvent` touches
only `outcome = 'started'` rows), and the `seq` primary key makes a second, racing sealer
fail instead of forking the chain. Old rows (`hash_version` 1 and 2) are sealed and
verified the same way; their content hashes are unchanged.

**What it detects.** A rewritten sealed row (even with a recomputed content hash), sealed
rows deleted or the log truncated below the newest checkpoint, a forged, re-signed or
removed checkpoint, and — when the backup bucket is bound — a D1 checkpoint table rolled
back together with the log (the newest checkpoint in R2 must exist unchanged in D1).

**What it does not.** Rows written since the last scheduled run are protected only by the
unkeyed content hash until they are sealed (the cron runs daily; a shorter interval
shortens the window). Without the backup bucket, an attacker who can delete D1 rows can
also delete the whole checkpoint chain; verification then shows `checkpoints: 0` and a
large `unsealedEntries`, which is itself the signal. An attacker who holds the Worker
secret can forge anything.

## Abandoned events

An audit event is inserted as `started` and finalized by the same request. A request that
dies in between (isolate crash, timeout, lost write) used to leave the row open forever,
and the export and sealing both stop at the first open row. The scheduled
`finalizeAbandonedAuditEvents` runs before sealing and the export: rows still `started`
15 minutes after `occurred_at` are finalized as `failure` with
`event_context.finalization = "abandoned"` through the ordinary finalize path, so their
content hash is recomputed with the row's own hash version.

## Verifying the D1 log

`GET /api/admin/audit-events/verify` (`verifyAuditEventChain`) walks the positioned log in
pages (keyset on `log_pos`) and checks every content hash, contiguous positions, every
checkpoint's range digest and signature, the checkpoint chain, the R2 anchor, and that the
log does not end before the newest checkpoint. One request stops after 250,000 rows or
about 20 seconds; such a pass is reported with `verified: false`, `complete: false` and
`nextAfter`, and `?after=<nextAfter>` continues it. Only a complete pass with no problem
is `verified: true`. Fields: `verified`, `entries` (rows checked in this pass),
`legacyEntries`, `firstProblem` (kept for older clients; it also explains an incomplete
pass), `complete`, `checkedFrom`, `checkedThrough`, `nextAfter`, `totalEntries`,
`sealedThrough`, `unsealedEntries`, `checkpoints`, `anchor`
(`matched` / `absent` / `not_configured` / `unavailable` / `mismatch`).

`verifyAuditBackup` additionally checks the exported rows against the checkpoints stored in
the bucket and reports `checkpoints` and `checkpointsVerifiedThrough`, so a rewritten export
is caught without D1.

## Restore drill (runbook outline)

1. Create a scratch D1 database; recreate `audit_events` (same DDL as
   `src/db/schema.ts`).
2. Download all `audit-backup/*.jsonl` objects in date order and insert their rows into
   `audit_events` as-is, excluding `audit-backup-manifest` metadata lines.
3. Run `verifyAuditEventChain` against the restored table (or `verifyAuditBackup` over the
   objects directly): a clean bill of evidence means the restore is faithful.
4. Record the drill date and outcome in the operations log.

## Operators

- `wrangler r2 bucket create internal-auth-audit-backup` before deploying the binding;
  the binding ships in `wrangler.jsonc` and features fail safe until the bucket exists.
- Workers Logs retention is raised to its 30-day maximum (QST-1794159887-jwy decision);
  structured security audit retention remains one year in D1, and an audit-write failure
  still fails closed (the operation refuses to proceed without its audit record).
