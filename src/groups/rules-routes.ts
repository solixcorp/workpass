import { Hono, type Context } from "hono";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { auditStandaloneOperation } from "../audit/store";
import { ensureGroupRulesSchema } from "./rules-schema";
import { previewGroupRule, publicRule, reconcileGroupRules, type GroupRuleCondition, type GroupRuleDraft } from "./rules-engine";

export const groupRulesAdminRoutes = new Hono<{ Bindings: Env }>();

type RuleBody = {
  name?: unknown; conditions?: unknown; matchMode?: unknown; targetGroupIds?: unknown;
  excludedUserIds?: unknown; removeWhenUnmatched?: unknown; enabled?: unknown;
};
const operators = ["eq", "neq", "contains", "startsWith", "endsWith", "in"] as const;
const fields = ["email", "emailDomain", "name", "role"] as const;

function validateDraft(body: RuleBody): { draft: GroupRuleDraft; error?: string } {
  if (typeof body.name !== "string" || !body.name.trim() || body.name.trim().length > 128) return { draft: { conditions: [] }, error: "name must be 1-128 characters" };
  if (!Array.isArray(body.conditions) || body.conditions.length < 1 || body.conditions.length > 20) return { draft: { conditions: [] }, error: "conditions must contain 1-20 entries" };
  const conditions: GroupRuleCondition[] = [];
  for (const condition of body.conditions) {
    if (!condition || typeof condition !== "object" || Array.isArray(condition)) return { draft: { conditions: [] }, error: "Invalid condition" };
    const item = condition as Record<string, unknown>;
    if (typeof item.field !== "string" || !(fields as readonly string[]).includes(item.field) && !/^attr:[A-Za-z0-9_.:-]{1,64}$/.test(item.field)) return { draft: { conditions: [] }, error: "Invalid condition field" };
    if (typeof item.operator !== "string" || !(operators as readonly string[]).includes(item.operator)) return { draft: { conditions: [] }, error: "Invalid condition operator" };
    const value = item.value;
    const validValue = typeof value === "string" || typeof value === "number" && Number.isFinite(value) || typeof value === "boolean" || Array.isArray(value) && value.length > 0 && value.length <= 50 && value.every((entry) => typeof entry === "string");
    if (!validValue || item.operator === "in" && !Array.isArray(value) || item.operator !== "in" && Array.isArray(value)) return { draft: { conditions: [] }, error: "Invalid condition value" };
    conditions.push({ field: item.field as GroupRuleCondition["field"], operator: item.operator as GroupRuleCondition["operator"], value: value as GroupRuleCondition["value"] });
  }
  if (body.matchMode !== undefined && body.matchMode !== "all" && body.matchMode !== "any") return { draft: { conditions: [] }, error: "matchMode must be all or any" };
  if (!Array.isArray(body.targetGroupIds) || body.targetGroupIds.length < 1 || body.targetGroupIds.length > 100 || !body.targetGroupIds.every((id) => typeof id === "string" && id.length > 0 && id.length <= 128)) return { draft: { conditions: [] }, error: "targetGroupIds must contain 1-100 group IDs" };
  if (body.excludedUserIds !== undefined && (!Array.isArray(body.excludedUserIds) || body.excludedUserIds.length > 1000 || !body.excludedUserIds.every((id) => typeof id === "string" && id.length <= 256))) return { draft: { conditions: [] }, error: "excludedUserIds must be an array of user IDs" };
  if (body.removeWhenUnmatched !== undefined && typeof body.removeWhenUnmatched !== "boolean") return { draft: { conditions: [] }, error: "removeWhenUnmatched must be boolean" };
  if (body.enabled !== undefined && typeof body.enabled !== "boolean") return { draft: { conditions: [] }, error: "enabled must be boolean" };
  return { draft: {
    name: body.name.trim(), conditions, matchMode: (body.matchMode as "all" | "any" | undefined) ?? "all",
    targetGroupIds: [...new Set(body.targetGroupIds as string[])], excludedUserIds: (body.excludedUserIds as string[] | undefined) ?? [],
    removeWhenUnmatched: (body.removeWhenUnmatched as boolean | undefined) ?? true, enabled: body.enabled ?? false,
  } };
}

async function parseBody(context: Context<{ Bindings: Env }>): Promise<RuleBody | Response> {
  try {
    const body: unknown = await context.req.json();
    return body && typeof body === "object" && !Array.isArray(body) ? body as RuleBody : context.json({ error: "Invalid body" }, 400);
  } catch { return context.json({ error: "Invalid JSON body" }, 400); }
}
async function groupIdsExist(env: Env, ids: string[]): Promise<boolean> {
  if (!ids.length) return false;
  const rows = await env.DB.prepare(`SELECT id FROM directory_groups WHERE id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all<{ id: string }>();
  return rows.results.length === ids.length;
}
async function loadRules(env: Env) {
  const rows = await env.DB.prepare("SELECT * FROM directory_group_rules ORDER BY created_at DESC, id").all<Parameters<typeof publicRule>[0]>();
  return rows.results.map(publicRule);
}

groupRulesAdminRoutes.use("/group-rules", async (context, next) => { context.header("Cache-Control", "no-store"); await next(); });
groupRulesAdminRoutes.use("/group-rules/*", async (context, next) => { context.header("Cache-Control", "no-store"); await next(); });

groupRulesAdminRoutes.get("/group-rules", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  await ensureGroupRulesSchema(context.env);
  return context.json({ rules: await loadRules(context.env) });
});

groupRulesAdminRoutes.post("/group-rules/preview", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  const body = await parseBody(context); if (body instanceof Response) return body;
  const { draft, error } = validateDraft({ ...body, name: typeof body.name === "string" ? body.name : "preview" });
  if (error) return context.json({ error }, 400);
  return context.json(await previewGroupRule(context.env, draft));
});

groupRulesAdminRoutes.post("/group-rules", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  const body = await parseBody(context); if (body instanceof Response) return body;
  const { draft, error } = validateDraft(body);
  if (error) return context.json({ error }, 400);
  if (!await groupIdsExist(context.env, draft.targetGroupIds!)) return context.json({ error: "One or more target groups do not exist" }, 400);
  return auditStandaloneOperation(context.env, "directory.group_rule.create", context.req.path, async () => {
    await ensureGroupRulesSchema(context.env);
    const now = new Date().toISOString(), id = crypto.randomUUID();
    try {
      await context.env.DB.prepare(`INSERT INTO directory_group_rules (id,name,conditions_json,match_mode,target_group_ids,excluded_user_ids,remove_when_unmatched,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
        .bind(id, draft.name, JSON.stringify(draft.conditions), draft.matchMode, JSON.stringify(draft.targetGroupIds), JSON.stringify(draft.excludedUserIds), draft.removeWhenUnmatched ? 1 : 0, draft.enabled ? 1 : 0, actor.userId, now, now).run();
      const rule = (await loadRules(context.env)).find((item) => item.id === id)!;
      if (draft.enabled) await reconcileGroupRules(context.env, { ruleId: id, actorId: actor.userId });
      return { response: Response.json({ rule }, { status: 201 }), actorUserId: actor.userId, targetUserId: id };
    } catch (cause) {
      if (cause instanceof Error && cause.message.includes("UNIQUE constraint failed: directory_group_rules.name")) return { response: Response.json({ error: "A rule with this name already exists" }, { status: 409 }), actorUserId: actor.userId };
      throw cause;
    }
  });
});

groupRulesAdminRoutes.put("/group-rules/:id", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  const id = context.req.param("id"), body = await parseBody(context); if (body instanceof Response) return body;
  const { draft, error } = validateDraft(body); if (error) return context.json({ error }, 400);
  if (!await groupIdsExist(context.env, draft.targetGroupIds!)) return context.json({ error: "One or more target groups do not exist" }, 400);
  return auditStandaloneOperation(context.env, "directory.group_rule.update", context.req.path, async () => {
    await ensureGroupRulesSchema(context.env);
    const existing = await context.env.DB.prepare("SELECT enabled FROM directory_group_rules WHERE id = ?").bind(id).first<{ enabled: number }>();
    if (!existing) return { response: Response.json({ error: "Rule not found" }, { status: 404 }), actorUserId: actor.userId };
    await context.env.DB.prepare(`UPDATE directory_group_rules SET name=?, conditions_json=?, match_mode=?, target_group_ids=?, excluded_user_ids=?, remove_when_unmatched=?, enabled=?, updated_at=? WHERE id=?`)
      .bind(draft.name, JSON.stringify(draft.conditions), draft.matchMode, JSON.stringify(draft.targetGroupIds), JSON.stringify(draft.excludedUserIds), draft.removeWhenUnmatched ? 1 : 0, draft.enabled ? 1 : 0, new Date().toISOString(), id).run();
    if (draft.enabled || existing.enabled === 1) await reconcileGroupRules(context.env, { ruleId: id, actorId: actor.userId });
    const rule = (await loadRules(context.env)).find((item) => item.id === id)!;
    return { response: context.json({ rule }), actorUserId: actor.userId, targetUserId: id };
  });
});

for (const action of ["enable", "disable"] as const) {
  groupRulesAdminRoutes.post(`/group-rules/:id/${action}`, async (context) => {
    const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
    const id = context.req.param("id"), enabled = action === "enable";
    return auditStandaloneOperation(context.env, `directory.group_rule.${action}`, context.req.path, async () => {
      await ensureGroupRulesSchema(context.env);
      const update = await context.env.DB.prepare("UPDATE directory_group_rules SET enabled = ?, updated_at = ? WHERE id = ?").bind(enabled ? 1 : 0, new Date().toISOString(), id).run();
      if (update.meta.changes !== 1) return { response: Response.json({ error: "Rule not found" }, { status: 404 }), actorUserId: actor.userId };
      const result = await reconcileGroupRules(context.env, { ruleId: id, actorId: actor.userId });
      const rule = (await loadRules(context.env)).find((item) => item.id === id)!;
      return { response: context.json({ rule, ...result }), actorUserId: actor.userId, targetUserId: id };
    });
  });
}

groupRulesAdminRoutes.post("/group-rules/reconcile", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(context.env, "directory.group_rule.reconcile", context.req.path, async () => ({
    response: context.json(await reconcileGroupRules(context.env, { actorId: actor.userId })), actorUserId: actor.userId,
  }));
});

groupRulesAdminRoutes.delete("/group-rules/:id", async (context) => {
  const actor = await requireAdministrator(context); if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  return auditStandaloneOperation(context.env, "directory.group_rule.delete", context.req.path, async () => {
    await ensureGroupRulesSchema(context.env);
    const rule = await context.env.DB.prepare("SELECT enabled FROM directory_group_rules WHERE id = ?").bind(id).first<{ enabled: number }>();
    if (!rule) return { response: Response.json({ error: "Rule not found" }, { status: 404 }), actorUserId: actor.userId };
    if (rule.enabled === 1) return { response: Response.json({ error: "Disable this rule before deleting it" }, { status: 409 }), actorUserId: actor.userId };
    await context.env.DB.prepare("DELETE FROM directory_group_rules WHERE id = ?").bind(id).run();
    return { response: context.json({ deleted: true }), actorUserId: actor.userId, targetUserId: id };
  });
});
