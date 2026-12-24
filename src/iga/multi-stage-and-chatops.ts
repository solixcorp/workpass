import { appSubjectsSql, SUBJECT_PATTERN } from "../access/requests";
import { sealString, unsealString } from "../crypto/sealed";
import { assertOutboundHttpsUrl } from "../delivery/outbound";
import type { Env } from "../env";
import { userIsActive } from "../security/issuance-guard";

export class IgaError extends Error {
  constructor(message: string, readonly status: 400 | 401 | 403 | 404 | 409) {
    super(message);
  }
}

export function objectValue(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new IgaError("Invalid JSON object", 400);
  return value as Record<string, unknown>;
}

export function text(value: unknown, label: string, max: number, optional = false): string {
  if (optional && value === undefined) return "";
  if (typeof value !== "string" || value.length > max || (!optional && !value.trim())) {
    throw new IgaError(`Invalid ${label}`, 400);
  }
  return value.trim();
}

interface Stage {
  stageIndex: number;
  name: string;
  reviewerUserIds: string[];
  reviewerGroupIds: string[];
  minApprovals: number;
}

interface WorkflowRow {
  id: string;
  name: string;
  subject: string;
  stages_json: string;
  granted_ttl_seconds: number;
  chatops_kind: "slack" | "teams" | null;
  chatops_webhook_url: string | null;
  chatops_secret_encrypted: string | null;
  enabled: number;
}

interface StagedRequest {
  id: string;
  subject: string;
  workflowId: string;
  requesterUserId: string;
  justification: string;
  currentStage: number;
  status: "pending" | "approved" | "denied" | "cancelled" | "expired" | "revoked";
  grantedExpiresAt: string | null;
  createdAt: string;
  decidedAt: string | null;
}

const REQUEST_COLUMNS = `r.id, r.subject, r.workflow_id AS workflowId, r.requester_user_id AS requesterUserId,
  r.justification, r.current_stage AS currentStage, r.status, r.granted_expires_at AS grantedExpiresAt,
  r.created_at AS createdAt, r.decided_at AS decidedAt`;

const REVIEWER_MATCH = `(
  EXISTS (SELECT 1 FROM json_each(w.stages_json, '$[' || r.current_stage || '].reviewerUserIds') WHERE value = ?1)
  OR EXISTS (SELECT 1 FROM json_each(w.stages_json, '$[' || r.current_stage || '].reviewerGroupIds') AS g
    JOIN directory_group_members m ON m.group_id = g.value WHERE m.user_id = ?1)
)`;

const encoder = new TextEncoder();
const callbackWindow = 300;
const secretContext = (id: string) => `workpass:iga:chatops:${id}:v1`;

function workflowView(row: WorkflowRow) {
  return {
    id: row.id, name: row.name, subject: row.subject, stages: JSON.parse(row.stages_json) as Stage[],
    grantedTtlSeconds: row.granted_ttl_seconds, chatopsKind: row.chatops_kind, enabled: row.enabled === 1,
  };
}

function reviewerIds(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.length > 100) throw new IgaError(`Invalid ${label}`, 400);
  return [...new Set(value.map((id) => text(id, label, 256)))];
}

export async function createApprovalWorkflow(env: Env, input: Record<string, unknown>, createdBy: string) {
  const id = crypto.randomUUID();
  const name = text(input.name, "workflow name", 120);
  const subject = text(input.subject, "subject", 2010);
  if (!SUBJECT_PATTERN.test(subject) && !/^group:[A-Za-z0-9_.-]{1,128}$/.test(subject)) {
    throw new IgaError("Invalid entitlement subject", 400);
  }
  if (subject.startsWith("group:") && !await env.DB.prepare("SELECT 1 FROM directory_groups WHERE id = ?").bind(subject.slice(6)).first()) {
    throw new IgaError("Group not found", 404);
  }
  const ttl = input.grantedTtlSeconds === undefined ? 28_800 : input.grantedTtlSeconds;
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 60 || ttl > 2_592_000) {
    throw new IgaError("Grant duration must be between 60 seconds and 30 days", 400);
  }
  if (!Array.isArray(input.stages) || input.stages.length < 1 || input.stages.length > 5) {
    throw new IgaError("A workflow requires 1–5 stages", 400);
  }
  const stages = input.stages.map((value, stageIndex): Stage => {
    const stage = objectValue(value);
    const reviewerUserIds = reviewerIds(stage.reviewerUserIds, "reviewer user IDs");
    const reviewerGroupIds = reviewerIds(stage.reviewerGroupIds, "reviewer group IDs");
    const minApprovals = stage.minApprovals;
    if (stage.stageIndex !== stageIndex || typeof minApprovals !== "number" || !Number.isInteger(minApprovals) ||
      minApprovals < 1 || minApprovals > 100 || (!reviewerGroupIds.length && minApprovals > reviewerUserIds.length)) {
      throw new IgaError("Invalid stage order or approval quorum", 400);
    }
    return { stageIndex, name: text(stage.name, "stage name", 120), reviewerUserIds, reviewerGroupIds, minApprovals };
  });

  const kind = input.chatopsKind ?? null;
  let url: string | null = null;
  let encrypted: string | null = null;
  if (kind !== null) {
    if (kind !== "slack" && kind !== "teams") throw new IgaError("Invalid ChatOps provider", 400);
    try {
      const destination = assertOutboundHttpsUrl(text(input.chatopsWebhookUrl, "webhook URL", 4096), "ChatOps webhook");
      if (destination.username || destination.password || destination.hash) throw new Error("Invalid webhook URL");
      url = destination.href;
    } catch {
      throw new IgaError("A public HTTPS ChatOps webhook URL is required", 400);
    }
    const secret = text(input.chatopsSecret, "ChatOps secret", 1024);
    if (encoder.encode(secret).length < 32) throw new IgaError("ChatOps secret must be at least 32 bytes", 400);
    encrypted = await sealString(env, secret, secretContext(id));
  }

  const row: WorkflowRow = {
    id, name, subject, stages_json: JSON.stringify(stages), granted_ttl_seconds: ttl,
    chatops_kind: kind, chatops_webhook_url: url, chatops_secret_encrypted: encrypted, enabled: 1,
  };
  const inserted = await env.DB.prepare(
    `INSERT INTO iga_approval_workflows
       (id, name, subject, stages_json, granted_ttl_seconds, chatops_kind, chatops_webhook_url, chatops_secret_encrypted, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
  ).bind(id, name, subject, row.stages_json, ttl, kind, url, encrypted, createdBy, new Date().toISOString()).run();
  if (inserted.meta.changes !== 1) throw new IgaError("This workflow name or subject already exists", 409);
  return workflowView(row);
}

export async function listApprovalWorkflows(env: Env) {
  const rows = await env.DB.prepare("SELECT * FROM iga_approval_workflows ORDER BY name").all<WorkflowRow>();
  return rows.results.map(workflowView);
}

export async function setApprovalWorkflowEnabled(env: Env, id: string, enabled: unknown) {
  if (typeof enabled !== "boolean") throw new IgaError("enabled must be a boolean", 400);
  const result = await env.DB.prepare("UPDATE iga_approval_workflows SET enabled = ? WHERE id = ?").bind(Number(enabled), id).run();
  if (!result.meta.changes) throw new IgaError("Workflow not found", 404);
}

async function hmacKey(secret: string, usage: "sign" | "verify") {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

async function notifyStage(env: Env, workflow: WorkflowRow, request: StagedRequest) {
  if (!workflow.chatops_kind || !workflow.chatops_webhook_url || !workflow.chatops_secret_encrypted) return;
  try {
    const destination = assertOutboundHttpsUrl(workflow.chatops_webhook_url, "ChatOps webhook");
    const stage = (JSON.parse(workflow.stages_json) as Stage[])[request.currentStage]!;
    const title = `접근 요청 결재 · ${request.currentStage + 1}단계`;
    const detail = `${workflow.name} · ${stage.name}\n${request.subject}\n${request.justification}`;
    const reviewUrl = new URL("/requests", env.AUTH_BASE_URL).href;
    const decisions = [{ decision: "approve", label: "승인" }, { decision: "deny", label: "거절" }];
    const action = (decision: string) => ({ requestId: request.id, stageIndex: request.currentStage, decision });
    const body = JSON.stringify(workflow.chatops_kind === "slack" ? {
      text: title,
      blocks: [
        { type: "section", text: { type: "plain_text", text: `${title}\n${detail}`.slice(0, 2900) } },
        { type: "actions", elements: [
          ...decisions.map(({ decision, label }) => ({ type: "button", action_id: `workpass_${decision}`,
            text: { type: "plain_text", text: label }, value: JSON.stringify(action(decision)) })),
          { type: "button", action_id: "workpass_review", text: { type: "plain_text", text: "WorkPass에서 열기" }, url: reviewUrl },
        ] },
      ],
    } : {
      type: "message",
      attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: {
        type: "AdaptiveCard", version: "1.2", $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
        body: [{ type: "TextBlock", text: title, weight: "Bolder" }, { type: "TextBlock", text: detail.replace(/[\\`*_{}\[\]()#+\-.!<>]/g, "\\$&"), wrap: true }],
        actions: [
          ...decisions.map(({ decision, label }) => ({ type: "Action.Submit", title: label, data: action(decision) })),
          { type: "Action.OpenUrl", title: "WorkPass에서 열기", url: reviewUrl },
        ],
      } }],
    });
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const secret = await unsealString(env, workflow.chatops_secret_encrypted, secretContext(workflow.id));
    const signature = await crypto.subtle.sign("HMAC", await hmacKey(secret, "sign"), encoder.encode(`${timestamp}.${body}`));
    const hex = Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, "0")).join("");
    const response = await fetch(destination, {
      method: "POST", body, redirect: "manual", signal: AbortSignal.timeout(5000),
      headers: { "Content-Type": "application/json", "X-WorkPass-Timestamp": timestamp, "X-WorkPass-Signature": hex },
    });
    if (!response.ok) console.warn("IGA ChatOps delivery failed", { requestId: request.id, status: response.status });
  } catch {
    console.warn("IGA ChatOps delivery failed", { requestId: request.id });
  }
}

export async function createStagedRequest(env: Env, input: Record<string, unknown>, requesterId: string) {
  const subject = text(input.subject, "subject", 2010);
  const justification = text(input.justification, "justification", 2000);
  if (!await userIsActive(env, requesterId)) throw new IgaError("Inactive requester", 403);
  const workflow = await env.DB.prepare("SELECT * FROM iga_approval_workflows WHERE subject = ? AND enabled = 1")
    .bind(subject).first<WorkflowRow>();
  if (!workflow) throw new IgaError("No enabled workflow for this subject", 404);
  const request: StagedRequest = {
    id: crypto.randomUUID(), workflowId: workflow.id, subject, requesterUserId: requesterId, justification,
    currentStage: 0, status: "pending", grantedExpiresAt: null, createdAt: new Date().toISOString(), decidedAt: null,
  };
  const created = await env.DB.prepare(
    `INSERT INTO iga_staged_requests (id, workflow_id, subject, requester_user_id, justification, status, created_at)
     SELECT ?, id, subject, ?, ?, 'pending', ? FROM iga_approval_workflows WHERE id = ? AND enabled = 1
     ON CONFLICT DO NOTHING`,
  ).bind(request.id, requesterId, justification, request.createdAt, workflow.id).run();
  if (!created.meta.changes) throw new IgaError("The workflow is unavailable or a pending request already exists", 409);
  await notifyStage(env, workflow, request);
  return request;
}

export async function listStagedRequests(env: Env, userId: string) {
  const [options, mine, reviews] = await env.DB.batch([
    env.DB.prepare("SELECT name, subject FROM iga_approval_workflows WHERE enabled = 1 ORDER BY name"),
    env.DB.prepare(`SELECT ${REQUEST_COLUMNS} FROM iga_staged_requests r WHERE requester_user_id = ? ORDER BY created_at DESC LIMIT 100`).bind(userId),
    env.DB.prepare(`SELECT ${REQUEST_COLUMNS}, json_extract(w.stages_json, '$[' || r.current_stage || '].name') AS stageName,
        u.name AS userName, u.email AS userEmail
      FROM iga_staged_requests r JOIN iga_approval_workflows w ON w.id = r.workflow_id
      LEFT JOIN "user" u ON u.id = r.requester_user_id
      WHERE r.status = 'pending' AND r.requester_user_id <> ?1 AND ${REVIEWER_MATCH}
        AND NOT EXISTS (SELECT 1 FROM iga_stage_decisions d WHERE d.request_id = r.id
          AND d.stage_index = r.current_stage AND d.reviewer_user_id = ?1)
      ORDER BY r.created_at LIMIT 200`).bind(userId),
  ]);
  return { options: options!.results, mine: mine!.results, reviews: reviews!.results };
}

export async function decideStagedRequest(
  env: Env, requestId: string, reviewerId: string, input: Record<string, unknown>,
  callback?: { workflow: WorkflowRow; nonce: string; expiresAt: string },
) {
  const { decision } = input;
  if (decision !== "approve" && decision !== "deny") throw new IgaError("Invalid decision", 400);
  const note = text(input.note, "decision note", 2000, true) || null;
  const request = await env.DB.prepare(`SELECT ${REQUEST_COLUMNS} FROM iga_staged_requests r WHERE r.id = ?`)
    .bind(requestId).first<StagedRequest>();
  if (!request) throw new IgaError("Request not found", 404);
  const stage = input.stageIndex ?? request.currentStage;
  if (typeof stage !== "number" || !Number.isInteger(stage) || stage < 0 || stage > 4) throw new IgaError("Invalid stage", 400);
  const statements: D1PreparedStatement[] = [];
  if (callback) {
    statements.push(env.DB.prepare("INSERT INTO iga_chatops_nonces (workflow_id, nonce, expires_at) VALUES (?, ?, ?)")
      .bind(callback.workflow.id, callback.nonce, callback.expiresAt));
  }
  const recordedAt = new Date().toISOString();
  statements.push(env.DB.prepare(
    `INSERT INTO iga_stage_decisions (request_id, stage_index, reviewer_user_id, decision, via, note, decided_at)
     SELECT r.id, r.current_stage, ?1, ?2, ?3, ?4, ?5
     FROM iga_staged_requests r JOIN iga_approval_workflows w ON w.id = r.workflow_id
     JOIN "user" u ON u.id = ?1 AND coalesce(u.banned, 0) = 0
     WHERE r.id = ?6 AND r.current_stage = ?7 AND r.status = 'pending'
       AND r.requester_user_id <> ?1 AND ${REVIEWER_MATCH}
     ON CONFLICT DO NOTHING`,
  ).bind(reviewerId, decision, callback ? "chatops" : "web", note, recordedAt, requestId, stage));
  statements.push(env.DB.prepare(`SELECT ${REQUEST_COLUMNS} FROM iga_staged_requests r WHERE id = ?`).bind(requestId));

  const results = await env.DB.batch<StagedRequest>(statements).catch((error: unknown) => {
    if (callback && error instanceof Error && error.message.includes("UNIQUE constraint failed: iga_chatops_nonces.workflow_id, iga_chatops_nonces.nonce")) {
      throw new IgaError("Invalid ChatOps authentication", 401);
    }
    throw error;
  });
  if (!results.at(-2)?.meta.changes) throw new IgaError("No review is available for this reviewer and stage", 403);
  const updated = results.at(-1)!.results[0]!;
  if (updated.status === "pending" && updated.currentStage > stage) {
    const workflow = callback?.workflow ?? await env.DB.prepare("SELECT * FROM iga_approval_workflows WHERE id = ?")
      .bind(request.workflowId).first<WorkflowRow>();
    if (workflow) await notifyStage(env, workflow, updated);
  }
  return updated;
}

/** The adapter authenticates the chat user and maps their identity to a WorkPass user before signing. */
export async function decideChatOpsCallback(env: Env, headers: Headers, rawBody: Uint8Array, now = new Date()) {
  const unauthorized = () => new IgaError("Invalid ChatOps authentication", 401);
  const timestamp = headers.get("X-WorkPass-Timestamp") ?? "";
  const nonce = headers.get("X-WorkPass-Nonce") ?? "";
  const signature = headers.get("X-WorkPass-Signature") ?? "";
  if (!/^\d{10}$/.test(timestamp) || !/^[A-Za-z0-9_-]{1,128}$/.test(nonce) || !/^[0-9a-f]{64}$/i.test(signature) ||
    Math.abs(now.getTime() / 1000 - Number(timestamp)) > callbackWindow) throw unauthorized();

  let input: Record<string, unknown>;
  try {
    input = objectValue(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBody)));
  } catch {
    throw unauthorized();
  }
  if (typeof input.requestId !== "string" || input.requestId.length > 128) throw unauthorized();
  const workflow = await env.DB.prepare(`SELECT w.* FROM iga_approval_workflows w
    JOIN iga_staged_requests r ON r.workflow_id = w.id WHERE r.id = ?`).bind(input.requestId).first<WorkflowRow>();
  if (!workflow?.chatops_kind || !workflow.chatops_secret_encrypted) throw unauthorized();
  const secret = await unsealString(env, workflow.chatops_secret_encrypted, secretContext(workflow.id));
  const prefix = encoder.encode(`${timestamp}.${nonce}.`);
  const signed = new Uint8Array(prefix.length + rawBody.length);
  signed.set(prefix);
  signed.set(rawBody, prefix.length);
  const digest = Uint8Array.from(signature.match(/../g)!, (byte) => Number.parseInt(byte, 16));
  if (!await crypto.subtle.verify("HMAC", await hmacKey(secret, "verify"), digest, signed)) throw unauthorized();
  if (typeof input.stageIndex !== "number") throw new IgaError("stageIndex is required", 400);
  return decideStagedRequest(env, input.requestId, text(input.reviewerUserId, "reviewer user ID", 256), input, {
    workflow, nonce, expiresAt: new Date((Number(timestamp) + callbackWindow + 1) * 1000).toISOString(),
  });
}

export async function hasActiveStagedGrant(env: Env, userId: string, subject: string): Promise<boolean> {
  if (!userId || !subject) return false;
  return !!await env.DB.prepare(
    `SELECT 1 FROM iga_staged_requests WHERE requester_user_id = ?1
      AND status = 'approved' AND granted_expires_at > ?3 AND subject IN (
        ${appSubjectsSql("?2")} UNION SELECT 'group:' || group_id FROM app_policy_groups WHERE subject = ?2
      ) LIMIT 1`,
  ).bind(userId, subject, new Date().toISOString()).first();
}
