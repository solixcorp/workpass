import { Hono, type Context } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { parseAttributesInput } from "../objects/attributes";
import { MAX_NOTIFICATION_DEPTH, NOTIFICATION_DEPTH_KEY, notificationDepth } from "../policies/event-depth";
import { requireAdministrator } from "../security/authorization";
import { hmacSha256, hookDestination, signedHookHeaders } from "./inline-hooks";

export type WorkflowStep =
  | { kind: "add_to_group"; groupId: string }
  | { kind: "remove_from_group"; groupId: string }
  | { kind: "set_user_attribute"; key: string; value: string | number | boolean }
  | { kind: "revoke_user_sessions" }
  | { kind: "send_webhook"; url: string };

type WorkflowOutcome = "success" | "failure" | "denied";
type WorkflowRow = {
  id: string;
  name: string;
  trigger_event_type: string;
  condition_outcome: WorkflowOutcome | null;
  steps_json: string;
  enabled: number;
  last_run_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export interface WorkflowEvent {
  id: string;
  event_type: string;
  outcome: string;
  actor_user_id?: string | null;
  target_user_id?: string | null;
  event_context?: Record<string, unknown> | null;
}

type RunStatus = "succeeded" | "failed" | "skipped";
type StepResult = { index: number; kind: WorkflowStep["kind"]; status: RunStatus; reason?: string };
type Outcome = Pick<StepResult, "status" | "reason">;
const EVENT_TYPE = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const OBJECT_ID = /^\S{1,256}$/u;
const RESERVED_ATTRIBUTE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function onlyKeys(object: Record<string, unknown>, ...fields: string[]): boolean {
  return Object.keys(object).every((key) => fields.includes(key));
}

function validateSteps(input: unknown): WorkflowStep[] {
  if (!Array.isArray(input) || input.length < 1 || input.length > 10) throw new Error("A workflow needs 1–10 steps");
  return input.map((step, index) => {
    if (!isRecord(step)) throw new Error(`Invalid step ${index + 1}`);
    switch (step.kind) {
      case "add_to_group":
      case "remove_from_group":
        if (onlyKeys(step, "kind", "groupId") && typeof step.groupId === "string" && OBJECT_ID.test(step.groupId)) {
          return { kind: step.kind, groupId: step.groupId };
        }
        break;
      case "set_user_attribute": {
        const { key, value } = step;
        if (onlyKeys(step, "kind", "key", "value") && typeof key === "string" && !RESERVED_ATTRIBUTE_KEYS.has(key) &&
            (typeof value === "string" || typeof value === "number" || typeof value === "boolean") &&
            parseAttributesInput({ [key]: value }).ok) return { kind: step.kind, key, value };
        break;
      }
      case "revoke_user_sessions":
        if (onlyKeys(step, "kind")) return { kind: step.kind };
        break;
      case "send_webhook":
        if (onlyKeys(step, "kind", "url") && typeof step.url === "string" && step.url.length <= 2048) {
          return { kind: step.kind, url: hookDestination(step.url).href };
        }
        break;
    }
    throw new Error(`Invalid step ${index + 1}`);
  });
}

async function mergeUserAttribute(env: Env, userId: string, step: Extract<WorkflowStep, { kind: "set_user_attribute" }>, actor: string): Promise<Outcome> {
  // Compare the stored JSON in the write so concurrent workflows can merge
  // independent attributes without silently losing either update.
  for (let attempt = 0; attempt < 5; attempt++) {
    const row = await env.DB.prepare("SELECT attributes FROM object_attributes WHERE object_type = 'user' AND object_id = ?")
      .bind(userId).first<{ attributes: string }>();
    let previous: unknown;
    try { previous = row ? JSON.parse(row.attributes) : null; } catch { previous = null; }
    const merged = parseAttributesInput({ ...(isRecord(previous) ? previous : {}), [step.key]: step.value });
    if (!merged.ok) return { status: "failed", reason: "attribute_limits_exceeded" };
    const attributes = JSON.stringify(merged.attributes);
    const now = new Date().toISOString();
    const write = row
      ? env.DB.prepare(`UPDATE object_attributes SET attributes = ?, updated_by = ?, updated_at = ?
          WHERE object_type = 'user' AND object_id = ? AND attributes = ? AND EXISTS (SELECT 1 FROM "user" WHERE id = ?)`)
        .bind(attributes, actor, now, userId, row.attributes, userId)
      : env.DB.prepare(`INSERT INTO object_attributes (object_type, object_id, attributes, updated_by, updated_at)
          SELECT 'user', id, ?, ?, ? FROM "user" WHERE id = ? ON CONFLICT (object_type, object_id) DO NOTHING`)
        .bind(attributes, actor, now, userId);
    if ((await write.run()).meta.changes === 1) return { status: "succeeded" };
    if (!await env.DB.prepare('SELECT id FROM "user" WHERE id = ?').bind(userId).first()) {
      return { status: "skipped", reason: "target_user_not_found" };
    }
  }
  return { status: "failed", reason: "concurrent_attribute_update" };
}

async function sendWorkflowWebhook(env: Env, workflowId: string, event: WorkflowEvent, url: string): Promise<Outcome> {
  const endpoint = hookDestination(url);
  if (!env.AUTH_SECRET) return { status: "failed", reason: "signing_key_unavailable" };
  // Provision only this derived key to the receiver, scoped to the workflow and URL.
  const key = await hmacSha256(env.AUTH_SECRET, `workpass:workflow:webhook:v1\n${workflowId}\n${endpoint.href}`);
  const body = JSON.stringify({
    kind: "automation.workflow", workflow_id: workflowId, id: event.id, event_type: event.event_type,
    outcome: event.outcome, actor_user_id: event.actor_user_id ?? null, target_user_id: event.target_user_id ?? null,
  });
  const response = await fetch(endpoint.href, {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(5_000),
    headers: await signedHookHeaders(key, body, "Workflow"), body,
  });
  void response.body?.cancel().catch(() => undefined);
  return response.ok ? { status: "succeeded" } : { status: "failed", reason: `webhook_http_${response.status}` };
}

async function runStep(env: Env, workflow: WorkflowRow, event: WorkflowEvent, step: WorkflowStep): Promise<Outcome> {
  if (step.kind === "send_webhook") return sendWorkflowWebhook(env, workflow.id, event, step.url);
  const userId = event.target_user_id;
  if (!userId) return { status: "skipped", reason: "no_target_user" };
  switch (step.kind) {
    case "add_to_group": {
      const added = await env.DB.prepare(`INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at)
        SELECT directory_groups.id, "user".id, ?, ? FROM directory_groups CROSS JOIN "user"
        WHERE directory_groups.id = ? AND "user".id = ? ON CONFLICT (group_id, user_id) DO NOTHING`)
        .bind(workflow.created_by, new Date().toISOString(), step.groupId, userId).run();
      if (added.meta.changes === 0) {
        const { group_exists, user_exists } = (await env.DB.prepare(`SELECT
          EXISTS (SELECT 1 FROM directory_groups WHERE id = ?) AS group_exists,
          EXISTS (SELECT 1 FROM "user" WHERE id = ?) AS user_exists`)
          .bind(step.groupId, userId).first<{ group_exists: number; user_exists: number }>())!;
        if (!group_exists) return { status: "failed", reason: "group_not_found" };
        if (!user_exists) return { status: "skipped", reason: "target_user_not_found" };
      }
      break;
    }
    case "remove_from_group":
      await env.DB.prepare("DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ?").bind(step.groupId, userId).run();
      break;
    case "set_user_attribute":
      return mergeUserAttribute(env, userId, step, workflow.created_by);
    case "revoke_user_sessions": {
      const user = await env.DB.prepare('SELECT role FROM "user" WHERE id = ?').bind(userId).first<{ role: string | null }>();
      if (!user) return { status: "skipped", reason: "target_user_not_found" };
      if (user.role?.split(",").some((role) => role.trim() === "admin")) {
        return { status: "skipped", reason: "administrator_protected" };
      }
      // A simultaneous role change invalidates the authorization for this delete.
      await env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ? AND EXISTS (
        SELECT 1 FROM "user" WHERE id = ? AND role IS ?
      )`).bind(userId, userId, user.role).run();
      break;
    }
  }
  return { status: "succeeded" };
}

async function runWorkflow(env: Env, workflow: WorkflowRow, event: WorkflowEvent, manual = false) {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  // Reserve the event before its first side effect. An interrupted run keeps
  // the reservation so retrying an event cannot deliver a webhook twice.
  const claimed = await env.DB.prepare(`INSERT INTO automation_workflow_runs
    (id, workflow_id, trigger_event_id, status, step_results_json, created_at)
    SELECT ?, id, ?, 'failed', ?, ? FROM automation_workflows WHERE id = ? AND (? = 1 OR enabled = 1)
    ON CONFLICT (workflow_id, trigger_event_id) DO NOTHING`)
    .bind(id, event.id, JSON.stringify([{ status: "failed", reason: "run_incomplete" }]), createdAt, workflow.id, manual ? 1 : 0).run();
  if (claimed.meta.changes !== 1) return null;

  const stepResults: StepResult[] = [];
  let status: RunStatus = "skipped";
  let steps: WorkflowStep[];
  try {
    steps = validateSteps(JSON.parse(workflow.steps_json));
  } catch {
    steps = [];
    status = "failed";
  }
  for (const [index, step] of steps.entries()) {
    let result: Outcome;
    try {
      result = await runStep(env, workflow, event, step);
    } catch {
      result = { status: "failed", reason: "step_failed" };
    }
    stepResults.push({ index, kind: step.kind, ...result });
    if (result.status === "failed" || status === "skipped") status = result.status;
  }
  const stepResultsJson = JSON.stringify(steps.length ? stepResults : [{ status: "failed", reason: "invalid_workflow_steps" }]);
  await env.DB.batch([
    env.DB.prepare("UPDATE automation_workflow_runs SET status = ?, step_results_json = ? WHERE id = ?").bind(status, stepResultsJson, id),
    env.DB.prepare(`UPDATE automation_workflows SET last_run_at = ? WHERE id = ? AND (last_run_at IS NULL OR last_run_at < ?)`)
      .bind(createdAt, workflow.id, createdAt),
  ]);
  return { id, workflow_id: workflow.id, trigger_event_id: event.id, status, step_results_json: stepResultsJson, created_at: createdAt };
}

export async function runMatchingWorkflowsForEvent(env: Env, event: WorkflowEvent): Promise<void> {
  if (event.outcome === "started" || notificationDepth(event.event_context) >= MAX_NOTIFICATION_DEPTH) return;
  const { results: workflows } = await env.DB.prepare(`SELECT * FROM automation_workflows
    WHERE enabled = 1 AND trigger_event_type = ? AND (condition_outcome IS NULL OR condition_outcome = ?)
    ORDER BY created_at, id`).bind(event.event_type, event.outcome).all<WorkflowRow>();
  for (const workflow of workflows) await runWorkflow(env, workflow, event);
}

type AdminContext = { Bindings: Env; Variables: { actorId: string } };
export const workflowsAdminRoutes = new Hono<AdminContext>();

workflowsAdminRoutes.use("/workflows/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  const actor = await requireAdministrator(context as unknown as Context<{ Bindings: Env }>);
  if (actor instanceof Response) return actor;
  context.set("actorId", actor.userId);
  await next();
});

function publicWorkflow(row: WorkflowRow) {
  const { steps_json, ...workflow } = row;
  return { ...workflow, steps: JSON.parse(steps_json) as WorkflowStep[] };
}

function publicRun<T extends { step_results_json: string }>(row: T) {
  const { step_results_json, ...run } = row;
  return { ...run, step_results: JSON.parse(step_results_json) as Array<Outcome & Partial<StepResult>> };
}

workflowsAdminRoutes.get("/workflows", async (context) => {
  const { results } = await context.env.DB.prepare("SELECT * FROM automation_workflows ORDER BY created_at DESC, id").all<WorkflowRow>();
  return context.json({ workflows: results.map(publicWorkflow) });
});

function workflowDraft(raw: unknown) {
  if (!isRecord(raw)) throw new Error("Expected a workflow object");
  const { name, triggerEventType, conditionOutcome, steps } = raw;
  if (typeof name !== "string" || !name.trim() || name.trim().length > 128) throw new Error("Invalid workflow name");
  if (typeof triggerEventType !== "string" || triggerEventType.length > 128 || !EVENT_TYPE.test(triggerEventType)) {
    throw new Error("Invalid trigger event type");
  }
  if (conditionOutcome != null && conditionOutcome !== "success" && conditionOutcome !== "failure" && conditionOutcome !== "denied") {
    throw new Error("Invalid outcome condition");
  }
  return { name: name.trim(), triggerEventType, conditionOutcome: conditionOutcome ?? null, steps: validateSteps(steps) };
}

async function saveWorkflow(context: Context<AdminContext>, existingId?: string) {
  let draft: ReturnType<typeof workflowDraft>;
  try {
    draft = workflowDraft(await context.req.json());
  } catch (error) {
    return context.json({ error: error instanceof SyntaxError ? "Invalid JSON" : (error as Error).message }, 400);
  }
  const env = context.env;
  const actorUserId = context.get("actorId");
  const id = existingId ?? crypto.randomUUID();
  return auditStandaloneOperation(env, `automation.workflow.${existingId ? "update" : "create"}`, context.req.path, async () => {
    const now = new Date().toISOString();
    const fields = [draft.name, draft.triggerEventType, draft.conditionOutcome, JSON.stringify(draft.steps)];
    const statement = existingId === undefined
      ? env.DB.prepare(`INSERT INTO automation_workflows (id, name, trigger_event_type, condition_outcome, steps_json,
          created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT (name) DO NOTHING RETURNING *`).bind(id, ...fields, actorUserId, now, now)
      : env.DB.prepare(`UPDATE automation_workflows SET name = ?, trigger_event_type = ?, condition_outcome = ?, steps_json = ?, updated_at = ?
          WHERE id = ? RETURNING *`).bind(...fields, now, id);
    try {
      const workflow = await statement.first<WorkflowRow>();
      const response = workflow ? context.json({ workflow: publicWorkflow(workflow) }, existingId === undefined ? 201 : 200)
        : existingId === undefined ? context.json({ error: "Workflow name already exists" }, 409)
          : context.json({ error: "Workflow not found" }, 404);
      return { response, actorUserId };
    } catch (error) {
      if (error instanceof Error && error.message.includes("UNIQUE constraint failed: automation_workflows.name")) {
        return { response: context.json({ error: "Workflow name already exists" }, 409), actorUserId };
      }
      throw error;
    }
  }, { workflow_id: id, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
}

workflowsAdminRoutes.post("/workflows", (context) => saveWorkflow(context));
workflowsAdminRoutes.put("/workflows/:id", (context) => saveWorkflow(context, context.req.param("id")));

for (const action of ["enable", "disable"] as const) {
  workflowsAdminRoutes.post(`/workflows/:id/${action}`, async (context) => {
    const id = context.req.param("id");
    return auditStandaloneOperation(context.env, `automation.workflow.${action}`, context.req.path, async () => {
      const workflow = await context.env.DB.prepare("UPDATE automation_workflows SET enabled = ?, updated_at = ? WHERE id = ? RETURNING *")
        .bind(action === "enable" ? 1 : 0, new Date().toISOString(), id).first<WorkflowRow>();
      return {
        response: workflow ? context.json({ workflow: publicWorkflow(workflow) }) : context.json({ error: "Workflow not found" }, 404),
        actorUserId: context.get("actorId"),
      };
    }, { workflow_id: id, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
  });
}

workflowsAdminRoutes.delete("/workflows/:id", async (context) => {
  const id = context.req.param("id");
  return auditStandaloneOperation(context.env, "automation.workflow.delete", context.req.path, async () => {
    const env = context.env;
    const deleted = await env.DB.prepare("DELETE FROM automation_workflows WHERE id = ? AND enabled = 0 RETURNING id").bind(id).first();
    const existing = deleted ? null : await env.DB.prepare("SELECT id FROM automation_workflows WHERE id = ?").bind(id).first();
    return {
      response: deleted ? context.json({ deleted: true })
        : existing ? context.json({ error: "Disable the workflow before deleting it" }, 409)
          : context.json({ error: "Workflow not found" }, 404),
      actorUserId: context.get("actorId"),
    };
  }, { workflow_id: id, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
});

workflowsAdminRoutes.post("/workflows/:id/trigger", async (context) => {
  const id = context.req.param("id");
  let targetUserId: string | null = null;
  try {
    const text = await context.req.text();
    const body: unknown = text ? JSON.parse(text) : {};
    if (!isRecord(body)) return context.json({ error: "Invalid request body" }, 400);
    if (body.targetUserId != null) {
      if (typeof body.targetUserId !== "string" || !OBJECT_ID.test(body.targetUserId)) return context.json({ error: "Invalid target user ID" }, 400);
      targetUserId = body.targetUserId;
    }
  } catch {
    return context.json({ error: "Invalid JSON" }, 400);
  }
  return auditStandaloneOperation(context.env, "automation.workflow.trigger", context.req.path, async () => {
    const env = context.env;
    const actorUserId = context.get("actorId");
    const workflow = await env.DB.prepare("SELECT * FROM automation_workflows WHERE id = ?").bind(id).first<WorkflowRow>();
    if (!workflow) return { response: context.json({ error: "Workflow not found" }, 404), actorUserId };
    if (targetUserId && !await env.DB.prepare('SELECT id FROM "user" WHERE id = ?').bind(targetUserId).first()) {
      return { response: context.json({ error: "Target user not found" }, 400), actorUserId };
    }
    const run = await runWorkflow(env, workflow, {
      id: crypto.randomUUID(), event_type: workflow.trigger_event_type, outcome: workflow.condition_outcome ?? "success",
      actor_user_id: actorUserId, target_user_id: targetUserId,
    }, true);
    return {
      response: run ? context.json({ run: publicRun(run) }) : context.json({ error: "Workflow no longer exists" }, 404),
      actorUserId, targetUserId, eventContext: { run_id: run?.id, run_status: run?.status },
    };
  }, { workflow_id: id, [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH });
});

workflowsAdminRoutes.get("/workflows/:id/runs", async (context) => {
  const id = context.req.param("id");
  const env = context.env;
  if (!await env.DB.prepare("SELECT id FROM automation_workflows WHERE id = ?").bind(id).first()) {
    return context.json({ error: "Workflow not found" }, 404);
  }
  const { results } = await env.DB.prepare(`SELECT id, workflow_id, trigger_event_id, status, step_results_json, created_at
    FROM automation_workflow_runs WHERE workflow_id = ? ORDER BY created_at DESC, id LIMIT 50`)
    .bind(id).all<{ step_results_json: string } & Record<string, unknown>>();
  return context.json({ runs: results.map(publicRun) });
});
