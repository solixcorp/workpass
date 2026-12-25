import type { Env } from "../env";
import { ensureGroupRulesSchema } from "./rules-schema";
import { oidcAccessWithdrawalStatements } from "../db/oidc-offboarding";

export type GroupRuleCondition = {
  field: "email" | "emailDomain" | "name" | "role" | `attr:${string}`;
  operator: "eq" | "neq" | "contains" | "startsWith" | "endsWith" | "in";
  value: string | number | boolean | string[];
};

export type GroupRuleDraft = {
  name?: string;
  conditions: GroupRuleCondition[];
  matchMode?: "all" | "any";
  targetGroupIds?: string[];
  excludedUserIds?: string[];
  removeWhenUnmatched?: boolean;
  enabled?: boolean;
};

type RuleRow = {
  id: string; name: string; conditions_json: string; match_mode: "all" | "any";
  target_group_ids: string; excluded_user_ids: string; remove_when_unmatched: number;
  enabled: number; last_evaluated_at: string | null; created_by: string; created_at: string; updated_at: string;
};
type RuleUser = { id: string; email: string; name: string; role: string | null; banned: number | null };
type UserAttributes = Record<string, string | number | boolean | null>;

export function matchesGroupRule(user: RuleUser, attributes: UserAttributes, rule: Pick<RuleRow, "conditions_json" | "match_mode" | "excluded_user_ids"> | GroupRuleDraft): boolean {
  if (user.banned === 1) return false;
  const excluded = "excluded_user_ids" in rule ? parseStringArray(rule.excluded_user_ids) : rule.excludedUserIds ?? [];
  if (excluded.includes(user.id)) return false;
  const conditions = "conditions_json" in rule ? parseConditions(rule.conditions_json) : rule.conditions;
  const mode = "match_mode" in rule ? rule.match_mode : rule.matchMode ?? "all";
  if (!conditions.length) return false;
  const results = conditions.map((condition) => {
    const fieldValue = condition.field.startsWith("attr:")
      ? attributes[condition.field.slice(5)]
      : condition.field === "emailDomain"
        ? user.email.includes("@") ? user.email.slice(user.email.lastIndexOf("@") + 1) : ""
        : condition.field === "email" ? user.email
          : condition.field === "name" ? user.name : user.role ?? "";
    return compareValue(fieldValue, condition.operator, condition.value);
  });
  return mode === "all" ? results.every(Boolean) : results.some(Boolean);
}

function compareValue(actual: unknown, operator: GroupRuleCondition["operator"], expected: GroupRuleCondition["value"]): boolean {
  if (operator === "in") return Array.isArray(expected) && expected.some((value) => actual === value);
  if (Array.isArray(expected) || actual === undefined || actual === null) return false;
  if (operator === "eq") return actual === expected;
  if (operator === "neq") return actual !== expected;
  if (typeof actual !== "string" || typeof expected !== "string") return false;
  if (operator === "contains") return actual.includes(expected);
  if (operator === "startsWith") return actual.startsWith(expected);
  return actual.endsWith(expected);
}

function parseConditions(json: string): GroupRuleCondition[] {
  try { const value: unknown = JSON.parse(json); return Array.isArray(value) ? value as GroupRuleCondition[] : []; } catch { return []; }
}
function parseStringArray(json: string): string[] {
  try { const value: unknown = JSON.parse(json); return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []; } catch { return []; }
}

// Everything a rule reads about one person. It also runs in the guarded
// profile UPDATE, so the decision covers the rules, attributes and profile
// values current at commit time.
export const groupRuleSnapshot = `json_array(email, name, role, banned,
  (SELECT attributes FROM object_attributes WHERE object_type = 'user' AND object_id = "user".id),
  json((SELECT json_group_array(json_object('conditions_json', conditions_json, 'match_mode', match_mode, 'excluded_user_ids', excluded_user_ids))
    FROM (SELECT conditions_json, match_mode, excluded_user_ids FROM directory_group_rules
      WHERE enabled = 1 ORDER BY id))))`;

/**
 * Whether a self-service change of email or name would make any enabled rule
 * decide differently for this person, whether they would join or leave. A
 * login name is not a rule input, so a rename alone never changes a result.
 */
export async function evaluateGroupRuleChange(env: Env, userId: string, change: { email?: string; name?: string }) {
  const row = await env.DB.prepare(`SELECT ${groupRuleSnapshot} AS snapshot FROM "user" WHERE id = ?`)
    .bind(userId).first<{ snapshot: string }>();
  if (!row) return null;
  const [email, name, role, banned, attributesJson, rules] = JSON.parse(row.snapshot) as [
    string, string, string | null, number | null, string | null, Array<Pick<RuleRow, "conditions_json" | "match_mode" | "excluded_user_ids">>,
  ];
  const attributes = parseAttributes(attributesJson);
  const current = { id: userId, email, name, role, banned };
  const proposed = { ...current, email: change.email ?? email, name: change.name ?? name };
  const blocksChange = rules.some((rule) => matchesGroupRule(current, attributes, rule) !== matchesGroupRule(proposed, attributes, rule));
  return { snapshot: row.snapshot, email, name, blocksChange };
}

function parseAttributes(json: string | null): UserAttributes {
  if (!json) return {};
  try { const parsed: unknown = JSON.parse(json); return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as UserAttributes : {}; } catch { return {}; }
}

async function userAttributes(env: Env, userId: string): Promise<UserAttributes> {
  const row = await env.DB.prepare("SELECT attributes FROM object_attributes WHERE object_type = 'user' AND object_id = ?").bind(userId).first<{ attributes: string }>();
  return parseAttributes(row?.attributes ?? null);
}
async function releaseRuleMembership(env: Env, ruleId: string, groupId: string, userId: string): Promise<boolean> {
  await env.DB.prepare("DELETE FROM directory_group_rule_memberships WHERE rule_id = ? AND group_id = ? AND user_id = ?")
    .bind(ruleId, groupId, userId).run();
  const otherGrant = await env.DB.prepare("SELECT 1 AS found FROM directory_group_rule_memberships WHERE group_id = ? AND user_id = ? LIMIT 1")
    .bind(groupId, userId).first();
  if (otherGrant) return false;
  const clients = await env.DB.prepare("SELECT substr(subject, 6) AS clientId FROM app_policy_groups WHERE group_id = ? AND substr(subject, 1, 5) = 'oidc:'")
    .bind(groupId).all<{ clientId: string }>().catch(() => ({ results: [] as { clientId: string }[] }));
  const results = await env.DB.batch([
    env.DB.prepare("DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ? AND granted_by = 'group-rule'").bind(groupId, userId),
    ...clients.results.flatMap(({ clientId }) => oidcAccessWithdrawalStatements(env, clientId, userId)),
  ]);
  return results[0]!.meta.changes === 1;
}
function publicRule(row: RuleRow) {
  return {
    id: row.id, name: row.name, conditions: parseConditions(row.conditions_json), matchMode: row.match_mode,
    targetGroupIds: parseStringArray(row.target_group_ids), excludedUserIds: parseStringArray(row.excluded_user_ids),
    removeWhenUnmatched: row.remove_when_unmatched === 1, enabled: row.enabled === 1,
    lastEvaluatedAt: row.last_evaluated_at, createdBy: row.created_by, createdAt: row.created_at, updatedAt: row.updated_at,
  };
}

export async function previewGroupRule(env: Env, draft: GroupRuleDraft): Promise<{ matchedCount: number; sampleUsers: Array<{ id: string; email: string; name: string }> }> {
  const users = await env.DB.prepare('SELECT id, email, name, role, banned FROM "user" ORDER BY email, id').all<RuleUser>();
  let matchedCount = 0;
  const sampleUsers: Array<{ id: string; email: string; name: string }> = [];
  for (const user of users.results) {
    if (!matchesGroupRule(user, await userAttributes(env, user.id), draft)) continue;
    matchedCount++;
    if (sampleUsers.length < 20) sampleUsers.push({ id: user.id, email: user.email, name: user.name });
  }
  return { matchedCount, sampleUsers };
}

export async function reconcileGroupRules(env: Env, opts: { userId?: string; ruleId?: string; actorId?: string } = {}): Promise<{ added: number; removed: number; evaluatedUsers: number }> {
  await ensureGroupRulesSchema(env);
  const rulesResult = await env.DB.prepare(
    `SELECT * FROM directory_group_rules WHERE (? IS NULL AND enabled = 1) OR id = ? ORDER BY id`,
  ).bind(opts.ruleId ?? null, opts.ruleId ?? null).all<RuleRow>();
  const usersResult = await env.DB.prepare(`SELECT id, email, name, role, banned FROM "user" WHERE (? IS NULL OR id = ?) ORDER BY id`)
    .bind(opts.userId ?? null, opts.userId ?? null).all<RuleUser>();
  let added = 0, removed = 0;
  const evaluatedAt = new Date().toISOString();
  for (const rule of rulesResult.results) {
    let targetGroupIds = parseStringArray(rule.target_group_ids);
    const groups = await env.DB.prepare(`SELECT id FROM directory_groups WHERE id IN (${targetGroupIds.length ? targetGroupIds.map(() => "?").join(",") : "NULL"})`)
      .bind(...targetGroupIds).all<{ id: string }>();
    targetGroupIds = groups.results.map((group) => group.id);
    for (const user of usersResult.results) {
      const matches = rule.enabled === 1 && matchesGroupRule(user, await userAttributes(env, user.id), rule);
      if (matches) {
        const tracked = await env.DB.prepare("SELECT group_id FROM directory_group_rule_memberships WHERE rule_id = ? AND user_id = ?")
          .bind(rule.id, user.id).all<{ group_id: string }>();
        for (const { group_id: groupId } of tracked.results) {
          if (!targetGroupIds.includes(groupId) && await releaseRuleMembership(env, rule.id, groupId, user.id)) removed++;
        }
        for (const groupId of targetGroupIds) {
          const inserted = await env.DB.prepare(
            `INSERT OR IGNORE INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES (?, ?, 'group-rule', ?)`,
          ).bind(groupId, user.id, evaluatedAt).run();
          if (inserted.meta.changes === 1) added++;
          await env.DB.prepare(`INSERT OR IGNORE INTO directory_group_rule_memberships (rule_id, group_id, user_id, granted_at) VALUES (?, ?, ?, ?)`)
            .bind(rule.id, groupId, user.id, evaluatedAt).run();
        }
      } else if (rule.remove_when_unmatched === 1) {
        const owned = await env.DB.prepare("SELECT group_id FROM directory_group_rule_memberships WHERE rule_id = ? AND user_id = ?")
          .bind(rule.id, user.id).all<{ group_id: string }>();
        for (const { group_id: groupId } of owned.results) {
          if (await releaseRuleMembership(env, rule.id, groupId, user.id)) removed++;
        }
      }
    }
    await env.DB.prepare("UPDATE directory_group_rules SET last_evaluated_at = ? WHERE id = ?").bind(evaluatedAt, rule.id).run();
  }
  return { added, removed, evaluatedUsers: usersResult.results.length };
}

export { publicRule };
