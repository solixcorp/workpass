/**
 * Outbound SCIM executor: the actual remote call for one persisted
 * operation, shared by the administrator route (synchronous execution) and
 * the daily Worker Cron dispatcher (pending-operation drain). Configuration
 * comes from the deployment bindings; credentials stay in the environment.
 */

import type { Env } from "../env";
import { createScimUser, patchScimUser, validScimTargetUrl, type ScimTarget } from "./client";
import { resolveProvisioningBearerToken, type ProvisioningCredentialTarget } from "./oauth-token";
import { getObjectAttributes, type AttributeValue } from "../objects/attributes";
import { claimScimOperation, completeScimCreate, finishScimOperation, getScimOperation } from "./operations";
import { getScimUserMapping } from "./mappings";
import { insertAuditEvent } from "../audit/store";
import { disclose } from "../applications/disclosures";

export interface ScimExecutorConfig {
  targetId: string;
  target: ScimTarget;
  applicationId?: string;
}

/**
 * Resolve the single configured target. Fails closed unless provisioning is
 * enabled with a syntactically valid https (or dev-loopback) base URL.
 */
export function loadScimExecutorConfig(env: Env): ScimExecutorConfig | null {
  if (env.ENABLE_SCIM_PROVISIONING !== "true") return null;
  const targetId = env.SCIM_TARGET_ID;
  const baseUrl = env.SCIM_BASE_URL;
  const bearerToken = env.SCIM_BEARER_TOKEN;
  if (!targetId || !baseUrl || !bearerToken || !/^[A-Za-z0-9_-]{1,128}$/.test(targetId)) return null;
  try {
    if (!validScimTargetUrl(baseUrl, env.SCIM_DEV_LOOPBACK_TARGET === "true") || !bearerToken.trim()) return null;
    return { targetId, target: { baseUrl, bearerToken, allowLoopbackHttp: env.SCIM_DEV_LOOPBACK_TARGET === "true" } };
  } catch {
    return null;
  }
}

/**
 * Execute one claimed operation against the remote target. Attribute
 * release rides on create/update only when the operator flag is set.
 */
export async function executeScimOperation(env: Env, config: ScimExecutorConfig, operationId: string): Promise<boolean> {
  const operation = await getScimOperation(env, operationId);
  if (!operation || operation.target_id !== config.targetId) return false;
  if ((await claimScimOperation(env, operationId)) === false) return false;
  const attributeRelease = env.ENABLE_SCIM_ATTRIBUTE_RELEASE === "true";  const mapped = await getScimUserMapping(env, config.targetId, operation.user_id);
  if ((operation.operation === "create" && mapped) || (operation.operation !== "create" && !mapped)) {
    await finishScimOperation(env, operationId, "failed");
    return false;
  }
  const appTarget = config.targetId.startsWith("app:");
  const user = await env.DB.prepare(
    `SELECT id, email, name, username${appTarget ? ", banned" : ""} FROM "user" WHERE id = ?`,
  ).bind(operation.user_id).first<{ id: string; email: string; name: string; username: string | null; banned?: number | null }>();
  if (!user) {
    await finishScimOperation(env, operationId, "failed");
    return false;
  }
  const customAttributes: Record<string, AttributeValue> | undefined =
    operation.operation === "deactivate" || !attributeRelease
      ? undefined
      : (await getObjectAttributes(env, "user", operation.user_id)).attributes;
  const application = appTarget && !config.applicationId
    ? await env.DB.prepare("SELECT id FROM applications WHERE slug = ?").bind(config.targetId.slice(4)).first<{ id: string }>().catch(() => null)
    : null;
  const appId = config.applicationId ?? application?.id;
  const subject = appTarget ? (appId ? `app:${appId}` : null) : `scim:${config.targetId}`;
  const target: ScimTarget = { ...config.target, observeUserFields: (fields) => {
    if (subject) disclose(env, subject, user.id, "scim", fields);
  } };
  const result = operation.operation === "create"
    ? await createScimUser(target, { externalId: user.id, userName: user.username || user.email, displayName: user.name, email: user.email, active: true, customAttributes })
    : await patchScimUser(target, mapped!, operation.operation === "deactivate"
      ? { active: false }
      : { userName: user.username || user.email, displayName: user.name, email: user.email, ...(appTarget ? { active: !user.banned } : {}), customAttributes });
  try {
    if (!result.ok) {
      const unknown = result.kind === "outcome_unknown" || result.kind === "invalid_response";
      await finishScimOperation(env, operationId, unknown ? "outcome_unknown" : "failed", result.status ?? null);
      return false;
    }
    if (operation.operation === "create") {
      const created = result.value as { id: string };
      if (await completeScimCreate(env, operationId, config.targetId, operation.user_id, created.id)) return true;
      await finishScimOperation(env, operationId, "outcome_unknown", 201);
      return false;
    }
    return await finishScimOperation(env, operationId, "succeeded");
  } catch (error) {
    if (operation.operation !== "create") throw error;
    // A create may already have reached the target. If this write also fails, its lease still blocks removal.
    await finishScimOperation(env, operationId, "outcome_unknown", result.ok ? 201 : result.status ?? null).catch(() => undefined);
    return false;
  }
}

type AppScimTarget = ProvisioningCredentialTarget & { slug: string };

async function listEnabledAppScimTargets(env: Env): Promise<AppScimTarget[]> {
  try {
    const { results } = await env.DB.prepare(
      `SELECT slug, base_url, sealed_token, auth_mode, oauth_token_url, oauth_client_id,
              oauth_sealed_secret, oauth_scope, oauth_cached_token_sealed, oauth_token_expires_at
       FROM app_provisioning_targets WHERE enabled = 1`,
    ).all<AppScimTarget>();
    return results;
  } catch {
    // Older schemas store only bearer credentials.
    try {
      const { results } = await env.DB.prepare(
        "SELECT slug, base_url, sealed_token FROM app_provisioning_targets WHERE enabled = 1",
      ).all<AppScimTarget>();
      return results;
    } catch {
      return [];
    }
  }
}

/** Every target operations can be sent to now: the deployment's and each enabled application's. */
async function scimConfigs(env: Env): Promise<Map<string, ScimExecutorConfig>> {
  const configs = new Map<string, ScimExecutorConfig>();
  const globalConfig = loadScimExecutorConfig(env);
  if (globalConfig) configs.set(globalConfig.targetId, globalConfig);
  const targets = await listEnabledAppScimTargets(env);
  const allowLoopbackHttp = env.SCIM_DEV_LOOPBACK_TARGET === "true";
  for (const row of targets) {
    if (!validScimTargetUrl(row.base_url, allowLoopbackHttp)) continue;
    try {
      const token = await resolveProvisioningBearerToken(env, row.slug, row, allowLoopbackHttp);
      const targetId = `app:${row.slug}`;
      configs.set(targetId, { targetId, target: { baseUrl: row.base_url, bearerToken: token, allowLoopbackHttp } });
    } catch { /* unreadable credentials must never be sent */ }
  }
  return configs;
}

/** ?1 is the user ID and ?2 is the configured shared target, or NULL. */
export function scimAccountsStillOnQuery(hasAppTargets: boolean): string {
  return `SELECT targetId FROM (
    SELECT m.target_id AS targetId FROM scim_user_mappings m WHERE m.user_id = ?1
      AND COALESCE((SELECT o.operation || ':' || o.status FROM scim_operations o WHERE o.target_id = m.target_id AND o.user_id = ?1
        ORDER BY o.created_at DESC, o.rowid DESC LIMIT 1), '') != 'deactivate:succeeded'
    UNION
    SELECT target_id FROM scim_operations WHERE user_id = ?1 AND operation = 'create'
      AND status IN ('pending', 'in_progress', 'outcome_unknown')
  ) WHERE targetId = ?2${hasAppTargets ? " OR targetId IN (SELECT 'app:' || slug FROM app_provisioning_targets WHERE enabled = 1)" : ""}`;
}

/** Targets in use with a mapping that may still be active or an unresolved create. */
export async function scimAccountsStillOn(env: Env, userId: string): Promise<string[]> {
  const shared = loadScimExecutorConfig(env)?.targetId ?? null;
  const query = (hasAppTargets: boolean) => env.DB.prepare(scimAccountsStillOnQuery(hasAppTargets)).bind(userId, shared).all<{ targetId: string }>();
  const { results } = await query(true).catch((error) => {
    if (!(error instanceof Error) || !/no such table: app_provisioning_targets\b/i.test(error.message)) throw error;
    return query(false);
  });
  return results.map((row) => row.targetId);
}

/** Deactivate the user's remote accounts now rather than at the next run. Returns the targets still on. */
export async function turnOffScimAccounts(env: Env, userId: string): Promise<string[]> {
  const on = await scimAccountsStillOn(env, userId);
  if (!on.length) return on;
  const configs = await scimConfigs(env);
  const { createScimOperation } = await import("./operations");
  for (const targetId of on) {
    const config = configs.get(targetId);
    if (!config) continue;
    // Null when another operation is under way: that one decides, and the person asks again after it.
    const id = await createScimOperation(env, { targetId, userId, operation: "deactivate" });
    if (!id) continue;
    try {
      await executeScimOperation(env, config, id);
    } catch (error) {
      console.error("SCIM deactivation before removal failed", { operationId: id, name: error instanceof Error ? error.name : "UnknownError" });
      await finishScimOperation(env, id, "failed").catch(() => undefined);
    }
  }
  return scimAccountsStillOn(env, userId);
}

/** Drain queued SCIM operations: claimed oldest-first, capped per run. */
export async function dispatchPendingScimOperations(env: Env, maxOperations = 50): Promise<number> {
  const configs = await scimConfigs(env);
  if (!configs.size || maxOperations <= 0) return 0;
  const pending = await env.DB.prepare(
    `SELECT id, target_id FROM scim_operations WHERE status = 'pending' AND target_id IN (${[...configs.keys()].map(() => "?").join(",")}) ORDER BY created_at ASC, id ASC LIMIT ?`,
  ).bind(...configs.keys(), maxOperations).all<{ id: string; target_id: string }>();
  let executed = 0;
  for (const row of pending.results) {
    let succeeded: boolean;
    try {
      succeeded = await executeScimOperation(env, configs.get(row.target_id)!, row.id);
    } catch (error) {
      console.error("Pending SCIM operation execution failed", {
        operationId: row.id,
        name: error instanceof Error ? error.name : "UnknownError",
      });
      try { await finishScimOperation(env, row.id, "failed"); } catch { /* stays locked */ }
      continue;
    }
    if (succeeded) executed += 1;
  }
  if (pending.results.length >= maxOperations && maxOperations > 0) {
    const remaining = await env.DB.prepare(`SELECT COUNT(*) AS count FROM scim_operations WHERE status = 'pending' AND target_id IN (${[...configs.keys()].map(() => "?").join(",")})`)
      .bind(...configs.keys()).first<{ count: number }>();
    console.info("SCIM pending operations", { processed: pending.results.length, remaining: remaining?.count ?? 0 });
  }
  return executed;
}

/**
 * Queue an attribute-propagation update for a user: one attempt per
 * configured target. Unmapped users and single-active-operation conflicts
 * are recorded in the audit journal for operator reconciliation.
 */
export async function scheduleScimAttributeSync(env: Env, userId: string): Promise<boolean> {
  const config = loadScimExecutorConfig(env);
  if (!config || env.ENABLE_SCIM_ATTRIBUTE_RELEASE !== "true") return false;
  const mapped = await getScimUserMapping(env, config.targetId, userId);
  if (!mapped) {
    await recordSkippedAttributeSync(env, config.targetId, userId, "사용자 매핑 없음");
    return false;
  }
  const { createScimOperation } = await import("./operations");
  const id = await createScimOperation(env, { targetId: config.targetId, userId, operation: "update" });
  if (id === null) await recordSkippedAttributeSync(env, config.targetId, userId, "진행 중인 작업 있음");
  return id !== null;
}

/** Queue deactivation only for enabled app targets with an existing mapping. */
export async function scheduleScimDeactivation(env: Env, userId: string): Promise<void> {
  const rows = await env.DB.prepare(`SELECT m.target_id FROM scim_user_mappings m
    JOIN app_provisioning_targets t ON m.target_id = 'app:' || t.slug
    WHERE m.user_id = ? AND t.enabled = 1`).bind(userId).all<{ target_id: string }>();
  const { createScimOperation } = await import("./operations");
  for (const row of rows.results) await createScimOperation(env, { targetId: row.target_id, userId, operation: "deactivate" });
}

/** Queue the new identifiers against the same remote user records. */
export async function scheduleScimIdentitySync(env: Env, userId: string): Promise<void> {
  const { createScimOperation } = await import("./operations");
  const mapped = await env.DB.prepare(`SELECT m.target_id FROM scim_user_mappings m
    JOIN app_provisioning_targets t ON m.target_id = 'app:' || t.slug
    WHERE m.user_id = ? AND t.enabled = 1`).bind(userId).all<{ target_id: string }>();
  const defaultTarget = loadScimExecutorConfig(env)?.targetId;
  const targets = new Set(mapped.results.map(({ target_id }) => target_id));
  if (defaultTarget && await getScimUserMapping(env, defaultTarget, userId)) targets.add(defaultTarget);
  for (const targetId of targets) {
    if (!(await createScimOperation(env, { targetId, userId, operation: "update" }))) {
      await recordSkippedAttributeSync(env, targetId, userId, "진행 중인 작업 있음");
    }
  }
}

async function recordSkippedAttributeSync(env: Env, targetId: string, userId: string, reason: string): Promise<void> {
  await insertAuditEvent(env, {
    id: crypto.randomUUID(), actor_user_id: null, target_user_id: userId,
    event_type: "scim.operation.skipped", outcome: "failure", request_path: "/internal/scim/attributes",
    event_context: { targetId, reason },
  });
}
