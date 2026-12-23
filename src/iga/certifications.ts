import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { IgaError, text } from "./multi-stage-and-chatops";
import { userIsActive } from "../security/issuance-guard";
import { oidcClientsForIgaSubjectSql } from "./schema";

const CAMPAIGN_COLUMNS = `c.id, c.name, c.description, c.scope_type AS scopeType, c.scope_target_id AS scopeTargetId,
  c.reviewer_user_id AS reviewerUserId, c.status, c.due_at AS dueAt, c.created_at AS createdAt, c.completed_at AS completedAt`;

// Registry and protocol subjects can each have policy groups. SCIM entitlements
// also map to directory groups and are included as their underlying membership.
const APP_ENTITLEMENTS = `
  target AS (SELECT id, slug, protocol, binding FROM applications WHERE id = ?2),
  subjects(subject) AS (
    SELECT 'app:' || slug FROM target
    UNION SELECT protocol || ':' || binding FROM target WHERE binding IS NOT NULL AND protocol <> 'bookmark'
  ),
  groups(id) AS (
    SELECT group_id FROM app_policy_groups WHERE subject IN (SELECT subject FROM subjects)
    UNION SELECT eg.group_id FROM app_entitlement_groups eg
      JOIN app_entitlements e ON e.id = eg.entitlement_id JOIN target t ON t.id = e.application_id
  )`;

const COMPLETE_IF_REVIEWED = `UPDATE access_certification_campaigns SET status = 'completed', completed_at = ?
  WHERE id = ? AND status = 'active' AND NOT EXISTS (
    SELECT 1 FROM access_certification_items WHERE campaign_id = access_certification_campaigns.id AND decision = 'pending'
  )`;

export async function createCertificationCampaign(env: Env, input: Record<string, unknown>, createdBy: string) {
  const name = text(input.name, "campaign name", 120);
  const description = text(input.description, "description", 2000, true);
  const scopeTargetId = text(input.scopeTargetId, "scope target ID", 256);
  const reviewerUserId = text(input.reviewerUserId, "reviewer user ID", 256);
  const scopeType = input.scopeType;
  if (scopeType !== "group" && scopeType !== "application") throw new IgaError("Invalid scope type", 400);
  const due = new Date(text(input.dueAt, "due date", 64));
  if (!Number.isFinite(due.getTime()) || due.getTime() <= Date.now()) throw new IgaError("A future due date is required", 400);
  if (!await userIsActive(env, reviewerUserId)) throw new IgaError("Reviewer must be active", 400);

  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const dueAt = due.toISOString();
  const targetTable = scopeType === "group" ? "directory_groups" : "applications";
  const scope = scopeType === "group"
    ? "groups(id) AS (SELECT ?2), subjects(subject) AS (SELECT 'group:' || ?2)"
    : APP_ENTITLEMENTS;
  const result = await env.DB.batch([
    env.DB.prepare(`INSERT INTO access_certification_campaigns
      (id, name, description, scope_type, scope_target_id, reviewer_user_id, status, due_at, created_by, created_at)
      SELECT ?, ?, ?, ?, target.id, ?, 'active', ?, ?, ? FROM ${targetTable} target WHERE target.id = ?`)
      .bind(id, name, description, scopeType, reviewerUserId, dueAt, createdBy, createdAt, scopeTargetId),
    env.DB.prepare(`WITH ${scope}, snapshot(user_id, kind, ref) AS (
        SELECT user_id, 'group_member', group_id FROM directory_group_members WHERE group_id IN (SELECT id FROM groups)
        UNION ALL SELECT user_id, 'temporal_grant', 'legacy:' || request_id FROM app_temporal_grants
          WHERE revoked_at IS NULL AND expires_at > ?3 AND subject IN (SELECT subject FROM subjects)
        UNION ALL SELECT requester_user_id, 'temporal_grant', 'staged:' || id FROM iga_staged_requests
          WHERE status = 'approved' AND granted_expires_at > ?3 AND (
            subject IN (SELECT subject FROM subjects) OR subject IN (SELECT 'group:' || id FROM groups)
          )
      )
      INSERT INTO access_certification_items (id, campaign_id, user_id, user_email, user_name, entitlement_kind, entitlement_ref)
      SELECT lower(hex(randomblob(16))), ?1, u.id, u.email, u.name, s.kind, s.ref
      FROM snapshot s JOIN "user" u ON u.id = s.user_id
      WHERE EXISTS (SELECT 1 FROM access_certification_campaigns WHERE id = ?1)`)
      .bind(id, scopeTargetId, createdAt),
    env.DB.prepare(COMPLETE_IF_REVIEWED).bind(createdAt, id),
  ]);
  if (!result[0]!.meta.changes) throw new IgaError("Certification target not found", 404);
  const total = result[1]!.meta.changes;
  return { id, name, description, scopeType, scopeTargetId, reviewerUserId, dueAt, createdAt,
    status: total === 0 ? "completed" : "active", completedAt: total === 0 ? createdAt : null, total, decided: 0 };
}

export async function listCertificationCampaigns(env: Env) {
  const rows = await env.DB.prepare(`SELECT ${CAMPAIGN_COLUMNS},
    count(i.id) AS total, count(CASE WHEN i.decision <> 'pending' THEN 1 END) AS decided
    FROM access_certification_campaigns c LEFT JOIN access_certification_items i ON i.campaign_id = c.id
    GROUP BY c.id ORDER BY c.created_at DESC`).all();
  return rows.results;
}

export async function listCertificationReviews(env: Env, reviewerId: string) {
  const rows = await env.DB.prepare(`SELECT i.id, i.campaign_id AS campaignId, c.name AS campaignName,
    c.description, c.due_at AS dueAt, i.user_email AS userEmail, i.user_name AS userName,
    i.entitlement_kind AS entitlementKind, i.entitlement_ref AS entitlementRef
    FROM access_certification_items i JOIN access_certification_campaigns c ON c.id = i.campaign_id
    WHERE c.reviewer_user_id = ? AND c.status = 'active' AND i.decision = 'pending'
    ORDER BY c.due_at, c.id, i.user_email, i.id LIMIT 200`).bind(reviewerId).all();
  return rows.results;
}

export async function completeCertificationCampaign(env: Env, id: string) {
  const result = await env.DB.prepare(`UPDATE access_certification_campaigns SET status = 'completed', completed_at = ?
    WHERE id = ? AND status = 'active'`).bind(new Date().toISOString(), id).run();
  if (!result.meta.changes) throw new IgaError("No active campaign found", 404);
}

interface Item {
  user_id: string;
  entitlement_kind: "group_member" | "temporal_grant";
  entitlement_ref: string;
  reviewer_user_id: string;
}

function remediationStatements(
  env: Env, item: Item, guard: string, guardArgs: unknown[], actorId: string, decidedAt: string,
): D1PreparedStatement[] {
  const { user_id: userId, entitlement_ref: ref, entitlement_kind: kind } = item;
  const group = kind === "group_member";
  const [source, ...parts] = ref.split(":");
  const grantId = parts.join(":");
  const legacy = source === "legacy";
  if (!group && ((!legacy && source !== "staged") || !grantId)) throw new Error("Invalid certification grant reference");
  const subject = group ? "SELECT 'group:' || group_id FROM directory_group_members WHERE group_id = ? AND user_id = ?" : legacy
    ? "SELECT subject FROM app_temporal_grants WHERE request_id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?"
    : "SELECT subject FROM iga_staged_requests WHERE id = ? AND requester_user_id = ? AND status = 'approved' AND granted_expires_at > ?";
  const scopeArgs = group ? [ref, userId] : [grantId, userId, decidedAt];
  // The client set is resolved inside this transaction. A concurrent policy or
  // membership write cannot leave behind tokens for a client using this grant.
  const statements = ["oauthAccessToken", "oauthRefreshToken", "oauthConsent"].map((table) => env.DB.prepare(
    `DELETE FROM "${table}" WHERE "userId" = ? AND "clientId" IN (${oidcClientsForIgaSubjectSql(subject)}) AND ${guard}`,
  ).bind(userId, ...scopeArgs, ...guardArgs));
  if (group) {
    statements.push(env.DB.prepare(`DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ? AND ${guard}`)
      .bind(ref, userId, ...guardArgs));
  } else if (legacy) {
    statements.push(env.DB.prepare(`UPDATE app_temporal_grants SET revoked_at = ?, access_withdrawn_at = ?
      WHERE request_id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ? AND ${guard}`)
      .bind(decidedAt, decidedAt, ...scopeArgs, ...guardArgs));
    statements.push(env.DB.prepare(`UPDATE access_requests SET status = 'revoked', decided_at = ?, decided_by = ?
      WHERE id = ? AND user_id = ? AND status = 'approved'
        AND EXISTS (SELECT 1 FROM app_temporal_grants WHERE request_id = access_requests.id AND revoked_at = ?)
        AND ${guard}`).bind(decidedAt, actorId, grantId, userId, decidedAt, ...guardArgs));
  } else {
    statements.push(env.DB.prepare(`UPDATE iga_staged_requests SET status = 'revoked', decided_at = ?
      WHERE id = ? AND requester_user_id = ? AND status = 'approved' AND granted_expires_at > ? AND ${guard}`)
      .bind(decidedAt, ...scopeArgs, ...guardArgs));
  }
  return statements;
}

export async function decideCertificationItem(
  env: Env, campaignId: string, itemId: string, actor: { userId: string; administrator: boolean },
  input: Record<string, unknown>,
): Promise<Response> {
  const { decision } = input;
  if (decision !== "certified" && decision !== "revoked") throw new IgaError("Invalid certification decision", 400);
  const note = text(input.note, "decision note", 2000, true) || null;
  const item = await env.DB.prepare(`SELECT i.user_id, i.entitlement_kind, i.entitlement_ref, c.reviewer_user_id
    FROM access_certification_items i JOIN access_certification_campaigns c ON c.id = i.campaign_id
    WHERE i.id = ? AND c.id = ? AND c.status = 'active' AND i.decision = 'pending'`)
    .bind(itemId, campaignId).first<Item>();
  if (!item) throw new IgaError("No pending certification item found", 404);
  if ((!actor.administrator && item.reviewer_user_id !== actor.userId) || !await userIsActive(env, actor.userId)) {
    throw new IgaError("This certification review is not assigned to you", 403);
  }

  const eventType = decision === "certified" ? "iga.certification.certify" : "iga.certification.revoke";
  return auditStandaloneOperation(env, eventType, `/api/iga/certifications/${campaignId}/items/${itemId}/decide`, async () => {
    const decidedAt = new Date().toISOString();
    // Test the same pending item and active actor for each write in the batch.
    // Remediation runs before the item leaves pending and rolls back with it.
    const guard = `EXISTS (SELECT 1 FROM access_certification_items i
      JOIN access_certification_campaigns c ON c.id = i.campaign_id
      JOIN "user" u ON u.id = ? AND coalesce(u.banned, 0) = 0
      WHERE i.id = ? AND c.id = ? AND i.decision = 'pending' AND c.status = 'active'
        AND (c.reviewer_user_id = u.id OR (? = 1 AND instr(',' || u.role || ',', ',admin,') > 0)))`;
    const guardArgs = [actor.userId, itemId, campaignId, Number(actor.administrator)];
    const remediation = decision === "revoked" ? remediationStatements(env, item, guard, guardArgs, actor.userId, decidedAt) : [];
    const results = await env.DB.batch([
      ...remediation,
      env.DB.prepare(`UPDATE access_certification_items SET decision = ?, decided_by = ?, decision_note = ?, decided_at = ?
        WHERE id = ? AND ${guard}`).bind(decision, actor.userId, note, decidedAt, itemId, ...guardArgs),
      env.DB.prepare(COMPLETE_IF_REVIEWED).bind(decidedAt, campaignId),
    ]);
    return {
      response: results.at(-2)!.meta.changes === 1
        ? Response.json({ decision, decidedAt })
        : Response.json({ error: "The certification item is no longer available" }, { status: 409 }),
      actorUserId: actor.userId, targetUserId: item.user_id, eventContext: { campaignId, itemId },
    };
  });
}
