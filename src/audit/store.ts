import type { Env } from "../env";
import { notifySecurityEvent } from "../users/security-notices";
import { auditRequestContext, reportRequestFailure, type AuditOrigin, type AuditRequestState } from "./request-context";
import { signedBrowserDigest } from "../security/browser-device";
import { hashSessionToken } from "../users/login-history";
import {
  AuditRangeHasher,
  auditChainKey,
  checkpointAnchor,
  checkpointChainProblem,
  loadAuditCheckpoints,
  type CheckpointAnchor,
} from "./checkpoints";

export type AuditOutcome = "started" | "success" | "failure";

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_user_id: string | null;
  target_user_id: string | null;
  event_type: string;
  outcome: AuditOutcome;
  request_path: string;
  /** New in the policy-framework era; covered by content-hash v2. */
  client_ip?: string | null;
  /** JSON-serializable context snapshot for event matching. */
  event_context?: Record<string, unknown> | null;
}

/**
 * The tamper-evidence hash: v2 adds the client IP and the event-context JSON
 * so the policy framework's matcher surface stays covered by the chain.
 */
/**
 * Tamper evidence over the audit content: a per-entry hash recomputed and
 * verified by walking the log. Rows are never deleted before one year, and D1
 * itself is NOT claimed to be immutable — the hash detects modification or
 * deletion of finalized rows when operators verify the log or exports.
 *
 * v2 adds the client IP and the event-context JSON (both fields the policy
 * framework's event matcher reads); rows written by newer code carry
 * hash_version 2 while legacy rows keep v1.
 */
export async function auditContentHash(
  fields: AuditEvent & { hash?: string | null },
  version: number,
): Promise<string> {
  const canonical = JSON.stringify([
    fields.id,
    fields.occurred_at,
    fields.actor_user_id,
    fields.target_user_id,
    fields.event_type,
    fields.outcome,
    fields.request_path,
    ...(version >= 2 ? [fields.client_ip ?? null, fields.event_context ?? null] : []),
  ]);
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return toBase64(new Uint8Array(bytes));
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

type NewAuditEvent = Pick<AuditEvent, "id" | "actor_user_id" | "target_user_id" | "event_type" | "outcome" | "request_path"> &
  Partial<Pick<AuditEvent, "client_ip" | "event_context">> & { origin?: AuditOrigin };
type AuditInsertCondition = { sql: string; params?: (string | number | null)[] };

async function auditAttribution(env: Env, request: AuditRequestState | undefined, event: Pick<NewAuditEvent, "actor_user_id" | "target_user_id" | "request_path" | "origin">) {
  if (event.origin || request?.clientOrigin) return { origin: event.origin ?? request?.clientOrigin };
  if (!request) return { origin: { kind: "system" } };
  const actor = event.actor_user_id;
  const checkId = actor && request.deviceCheck?.userId === actor ? request.deviceCheck.id : null;
  const session = request.session;
  if (request.beforeSession && !session?.issued || !session) {
    return { origin: { kind: request.beforeSession || !actor ? "anonymous" : "unknown" }, ...(checkId ? { auditLink: { checkId } } : {}) };
  }
  if (actor && actor !== session.userId && actor !== session.impersonatedBy) return { origin: { kind: "unknown" } };
  if (session.impersonatedBy) return { origin: { kind: "impersonation", id: session.impersonatedBy }, impersonatedBy: session.impersonatedBy };
  const admin = (request.administrator || (session.privileged && /^\/api\/(?:auth\/)?admin(?:\/|$)/.test(event.request_path))) &&
    (event.target_user_id !== session.userId || !event.target_user_id);
  const origin = { kind: admin ? "admin" : "person" };
  if (actor !== session.userId) return { origin };
  request.sessionLink ??= Promise.all([
    hashSessionToken(session.token),
    request.request ? signedBrowserDigest(env, actor, request.request).catch(() => null) : null,
  ]).then(([sessionHash, browserDigest]) => ({ sessionHash, browserDigest }));
  const { sessionHash, browserDigest } = await request.sessionLink;
  return { origin, auditLink: { sessionHash, ...(browserDigest ? { browserDigest } : {}), ...(session.issued ? { issued: true } : {}), ...(checkId ? { checkId } : {}) } };
}

export function insertAuditEvent(env: Env, event: NewAuditEvent): Promise<void>;
/** Commit a terminal audit event in the same transaction as the operation it records. */
export function insertAuditEvent<T>(env: Env, event: NewAuditEvent, statements: D1PreparedStatement[], condition?: AuditInsertCondition): Promise<D1Result<T>[]>;
export async function insertAuditEvent<T>(
  env: Env,
  event: NewAuditEvent,
  statements?: D1PreparedStatement[],
  condition?: AuditInsertCondition,
): Promise<D1Result<T>[] | void> {
  const occurredAt = new Date().toISOString();
  const request = auditRequestContext.getStore();
  const clientIp = event.client_ip === undefined ? request?.ip ?? null : event.client_ip;
  const eventContext = {
    ...event.event_context,
    ...(request?.geo ? { geo: request.geo } : {}),
    ...(request?.device ? { device: request.device } : {}),
    ...(request?.client ? { client: request.client } : {}),
    ...(request?.traceId ? { traceId: request.traceId } : {}),
    ...await auditAttribution(env, request, event),
  };
  const contentHash = await auditContentHash({ ...event, occurred_at: occurredAt, client_ip: clientIp, event_context: eventContext }, 2);
  // Single statement: the log position is assigned inside SQL so concurrent
  // inserts cannot claim the same position.
  const statement = env.DB.prepare(
    `INSERT INTO audit_events
      (id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path,
       client_ip, event_context, hash_version, log_pos, content_hash)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 2, (SELECT COALESCE(MAX(log_pos), 0) + 1 FROM audit_events), ?
     ${condition ? `WHERE ${condition.sql}` : ""}`,
  )
    .bind(
      event.id,
      occurredAt,
      event.actor_user_id,
      event.target_user_id,
      event.event_type,
      event.outcome,
      event.request_path,
      clientIp,
      eventContext === undefined ? null : JSON.stringify(eventContext),
      contentHash,
      ...(condition?.params ?? []),
    );
  const results = statements ? await env.DB.batch<T>([...statements, statement]) : undefined;
  if (!statements) await statement.run();
  if (condition && results?.at(-1)?.meta.changes === 0) return results;
  // Notification rules evaluate best-effort: enqueue failures must never
  // break the audit write (the deferred import avoids a module cycle).
  try {
    const { enqueueEventNotifications } = await import("../policies/notifications");
    await enqueueEventNotifications(env, {
      ...event,
      occurred_at: occurredAt,
      client_ip: clientIp,
      event_context: eventContext ?? null,
      hash_version: 2,
    } as AuditEvent & { hash_version: number });
  } catch {
    // Queue-less behavior is the documented failsafe.
  }
  if (event.outcome !== "started") {
    try {
      const { runMatchingWorkflowsForEvent } = await import("../hooks/workflows");
      await runMatchingWorkflowsForEvent(env, { ...event, event_context: eventContext ?? null });
    } catch {
      // Optional table or workflow failures must never break audit writes.
    }
  }
  if (event.outcome === "success") await notifySecurityEvent(env, event.event_type, event.target_user_id ?? event.actor_user_id, eventContext);
  return results;
}

export async function updateAuditEvent(
  env: Env,
  id: string,
  update: Pick<AuditEvent, "actor_user_id" | "target_user_id" | "outcome"> & { event_context?: Record<string, unknown> },
): Promise<void> {
  const row = await env.DB.prepare(
    `SELECT id, occurred_at, event_type, request_path, client_ip, event_context,
            COALESCE(hash_version, 1) AS hash_version
     FROM audit_events WHERE id = ?`,
  ).bind(id).first<AuditEvent & { client_ip: string | null; event_context: string | null; hash_version: number }>();
  if (!row) throw new Error("Audit event is missing");
  const eventContext = row.event_context === null ? null : JSON.parse(row.event_context) as Record<string, unknown>;
  const traceId = eventContext?.traceId;
  const request = auditRequestContext.getStore();
  const attribution = traceId && traceId === request?.traceId
    ? await auditAttribution(env, request, { ...update, request_path: row.request_path })
    : null;
  const mergedContext = update.event_context || attribution
    ? { ...eventContext, ...update.event_context, ...(traceId ? { traceId } : {}), ...attribution }
    : eventContext;
  if (attribution && mergedContext && !("auditLink" in attribution)) delete mergedContext.auditLink;
  const contentHash = await auditContentHash({
    ...row,
    event_context: mergedContext,
    actor_user_id: update.actor_user_id,
    target_user_id: update.target_user_id,
    outcome: update.outcome,
  }, row.hash_version);
  const result = await env.DB.prepare(
    `UPDATE audit_events
     SET actor_user_id = ?, target_user_id = ?, outcome = ?, event_context = ?, content_hash = ?
     WHERE id = ? AND outcome = 'started'`,
  )
    .bind(update.actor_user_id, update.target_user_id, update.outcome, mergedContext === null ? null : JSON.stringify(mergedContext), contentHash, id)
    .run();
  if (result.meta.changes !== 1) {
    throw new Error("Audit event is missing or already finalized");
  }
  try {
    const { runMatchingWorkflowsForEvent } = await import("../hooks/workflows");
    await runMatchingWorkflowsForEvent(env, {
      id,
      event_type: row.event_type,
      outcome: update.outcome,
      actor_user_id: update.actor_user_id,
      target_user_id: update.target_user_id,
      event_context: mergedContext,
    });
  } catch {
    // Optional table or workflow failures must never break audit writes.
  }
  if (update.outcome === "success") await notifySecurityEvent(env, row.event_type, update.target_user_id ?? update.actor_user_id, mergedContext);
}

export interface AuditChainVerification {
  /** True only for a complete pass with no problem. */
  verified: boolean;
  /** Positioned rows checked in this pass. */
  entries: number;
  legacyEntries: number;
  firstProblem: string | null;
  /** Whether the pass reached the end of the log. */
  complete: boolean;
  /** The pass covered log positions after `checkedFrom` through `checkedThrough`. */
  checkedFrom: number;
  checkedThrough: number;
  /** Pass this as `after` to continue an incomplete pass. */
  nextAfter: number | null;
  totalEntries: number;
  /** Highest log position covered by a keyed checkpoint, and the rows after it. */
  sealedThrough: number;
  unsealedEntries: number;
  checkpoints: number;
  /** Whether the newest checkpoint in the backup bucket matches the database. */
  anchor: CheckpointAnchor;
}

type PositionedRow = {
  id: string;
  occurred_at: string;
  actor_user_id: string | null;
  target_user_id: string | null;
  event_type: string;
  outcome: AuditOutcome;
  request_path: string;
  log_pos: number;
  content_hash: string | null;
  client_ip: string | null;
  event_context: string | null;
  hash_version: number;
};

export interface AuditChainVerificationOptions {
  /** Start after this log position (continuing an earlier incomplete pass). */
  after?: number;
  pageSize?: number;
  /** Stop after this many rows or this much wall time and report an incomplete pass. */
  maxRows?: number;
  budgetMs?: number;
}

/**
 * Walk the positioned log page by page (keyset on log_pos): every content
 * hash must match, positions must be contiguous, every keyed checkpoint's
 * range digest must match its rows, and the log must not end before the
 * newest checkpoint. A pass that runs out of its row or time budget reports
 * how far it got and is never reported as verified.
 */
export async function verifyAuditEventChain(env: Env, options: AuditChainVerificationOptions = {}): Promise<AuditChainVerification> {
  const after = Math.max(0, Math.floor(options.after ?? 0));
  const pageSize = Math.min(Math.max(options.pageSize ?? 1000, 1), 5000);
  const maxRows = options.maxRows ?? 250_000;
  const deadline = Date.now() + (options.budgetMs ?? 20_000);

  const key = await auditChainKey(env);
  const checkpoints = await loadAuditCheckpoints(env);
  let firstProblem = await checkpointChainProblem(key, checkpoints);
  const anchor = await checkpointAnchor(env, key, checkpoints);
  firstProblem ??= anchor.problem;
  const sealedThrough = Math.max(checkpoints.at(-1)?.end_pos ?? 0, anchor.anchoredThrough);

  // Only checkpoints that start inside this pass can be recomputed in full.
  const pending = checkpoints.filter((checkpoint) => checkpoint.start_pos > after);
  let checkpointIndex = 0;
  let hasher: AuditRangeHasher | null = null;

  let entries = 0;
  let lastPos = after;
  let complete = false;
  while (firstProblem === null) {
    if (entries >= maxRows || Date.now() > deadline) {
      // Out of budget exactly at the end of the log still counts as complete.
      const more = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE log_pos > ? LIMIT 1")
        .bind(lastPos).first<{ found: number }>();
      complete = !more;
      break;
    }
    const requested = Math.min(pageSize, maxRows - entries);
    const rows = await env.DB.prepare(
      `SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path,
              log_pos, content_hash, client_ip, event_context,
              COALESCE(hash_version, 1) AS hash_version
       FROM audit_events WHERE log_pos > ? ORDER BY log_pos ASC LIMIT ?`,
    ).bind(lastPos, requested).all<PositionedRow>();
    for (const row of rows.results) {
      // Positions are assigned as MAX+1 at insert time, so a missing or
      // duplicated position means entries were removed or the log was replaced.
      if (row.log_pos !== lastPos + 1) {
        firstProblem = `log positions are not contiguous at ${row.log_pos}`;
        break;
      }
      const recomputed = await auditContentHash({
        ...row,
        event_context: row.event_context === null ? null : JSON.parse(row.event_context) as Record<string, unknown>,
      }, row.hash_version);
      if (recomputed !== row.content_hash) {
        firstProblem = `entry at log position ${row.log_pos} has a modified content hash`;
        break;
      }
      const checkpoint = pending[checkpointIndex];
      if (checkpoint && row.log_pos === checkpoint.start_pos) hasher = new AuditRangeHasher();
      if (checkpoint && hasher) {
        hasher.add(row.log_pos, row.content_hash);
        if (row.log_pos === checkpoint.end_pos) {
          if ((await hasher.digest()) !== checkpoint.range_hash) {
            firstProblem = `entries sealed by audit checkpoint ${checkpoint.seq} (log positions ${checkpoint.start_pos}-${checkpoint.end_pos}) were modified`;
            break;
          }
          hasher = null;
          checkpointIndex += 1;
        }
      }
      lastPos = row.log_pos;
      entries += 1;
    }
    if (firstProblem !== null) break;
    if (rows.results.length < requested) {
      complete = true;
      break;
    }
  }

  // Rows that a checkpoint sealed must still exist: a shorter log was truncated.
  if (firstProblem === null && complete && lastPos < sealedThrough) {
    firstProblem = `the log ends at position ${lastPos} but checkpoints sealed it through position ${sealedThrough}`;
  }
  const counts = await env.DB.prepare(
    `SELECT COUNT(log_pos) AS positioned, COUNT(*) - COUNT(log_pos) AS legacy,
            COALESCE(SUM(CASE WHEN log_pos > ? THEN 1 ELSE 0 END), 0) AS unsealed
     FROM audit_events`,
  ).bind(sealedThrough).first<{ positioned: number; legacy: number; unsealed: number }>();
  const incomplete = firstProblem === null && !complete;
  return {
    verified: firstProblem === null && complete,
    entries,
    legacyEntries: counts?.legacy ?? 0,
    // Older clients only read verified/firstProblem: say why a clean pass is not a verdict.
    firstProblem: incomplete
      ? `verification stopped after log position ${lastPos} before the end of the log; continue with after=${lastPos}`
      : firstProblem,
    complete,
    checkedFrom: after,
    checkedThrough: lastPos,
    nextAfter: incomplete ? lastPos : null,
    totalEntries: counts?.positioned ?? 0,
    sealedThrough,
    unsealedEntries: counts?.unsealed ?? 0,
    checkpoints: checkpoints.length,
    anchor: anchor.anchor,
  };
}

/**
 * Finalize audit events whose request never finished them (a crashed isolate,
 * a timeout, a lost finalize write) so they do not hold back the backup
 * watermark and checkpoint sealing forever. Each row goes through the same
 * finalize path as a live request, so its content hash is recomputed with the
 * row's own hash version.
 */
export async function finalizeAbandonedAuditEvents(
  env: Env,
  atMs: number,
  options: { olderThanMs?: number; limit?: number } = {},
): Promise<{ finalized: number }> {
  const cutoff = new Date(atMs - (options.olderThanMs ?? 15 * 60_000)).toISOString();
  const rows = await env.DB.prepare(
    `SELECT id, actor_user_id, target_user_id FROM audit_events
     WHERE outcome = 'started' AND occurred_at < ? ORDER BY occurred_at ASC LIMIT ?`,
  ).bind(cutoff, options.limit ?? 500).all<{ id: string; actor_user_id: string | null; target_user_id: string | null }>();
  let finalized = 0;
  for (const row of rows.results) {
    try {
      await updateAuditEvent(env, row.id, {
        actor_user_id: row.actor_user_id,
        target_user_id: row.target_user_id,
        outcome: "failure",
        event_context: { finalization: "abandoned", finalizedAt: new Date(atMs).toISOString() },
      });
      finalized += 1;
    } catch {
      // Finalized by its own request in the meantime.
    }
  }
  return { finalized };
}

export async function auditStandaloneOperation(
  env: Env,
  eventType: string,
  requestPath: string,
  operation: () => Promise<{
    response: Response;
    actorUserId?: string | null;
    targetUserId?: string | null;
    eventContext?: Record<string, unknown>;
  }>,
  eventContext?: Record<string, unknown>,
): Promise<Response> {
  const id = crypto.randomUUID();
  try {
    await insertAuditEvent(env, {
      id,
      actor_user_id: null,
      target_user_id: null,
      event_type: eventType,
      outcome: "started",
      request_path: requestPath,
      event_context: eventContext,
    });
  } catch (error) {
    reportRequestFailure(error, "audit_write_failed");
    return Response.json({ error: "Audit event could not be recorded" }, { status: 503 });
  }

  let result: Awaited<ReturnType<typeof operation>>;
  try {
    result = await operation();
  } catch (operationError) {
    reportRequestFailure(operationError);
    try {
      await updateAuditEvent(env, id, {
        actor_user_id: null,
        target_user_id: null,
        outcome: "failure",
      });
    } catch {
      // Keep the started event for later reconciliation.
    }
    return Response.json({ error: "Operation failed", eventId: id }, { status: 500 });
  }

  try {
    await updateAuditEvent(env, id, {
      actor_user_id: result.actorUserId ?? null,
      target_user_id: result.targetUserId ?? null,
      outcome: result.response.ok ? "success" : "failure",
      event_context: result.eventContext,
    });
  } catch (error) {
    reportRequestFailure(error, "audit_finalize_failed");
    return Response.json(
      { error: "Operation audit finalization failed", eventId: id },
      { status: 503 },
    );
  }

  return result.response;
}
