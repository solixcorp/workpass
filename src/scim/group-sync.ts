import type { Env } from "../env";
import { upsertScimGroup, type ScimGroupInput, type ScimTarget } from "./client";
import { disclose } from "../applications/disclosures";

export async function ensureScimGroupSyncSchema(env: Env): Promise<void> {
  try { await env.DB.prepare("ALTER TABLE app_provisioning_targets ADD COLUMN sync_groups INTEGER NOT NULL DEFAULT 0 CHECK (sync_groups IN (0, 1))").run(); } catch { /* already present */ }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS scim_group_mappings (
    target_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    external_group_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    synced_at TEXT NOT NULL,
    PRIMARY KEY (target_id, group_id)
  )`).run();
}

const GROUP_SYNC_LIMIT = 50;

export async function syncScimGroups(
  env: Env,
  app: { slug: string; id?: string; protocolSubject: string | null },
  target: ScimTarget,
  lease: { owner: string; heartbeat: () => Promise<void> },
): Promise<{ groupsSynced: number; groupsFailed: number }> {
  const targetId = `app:${app.slug}`;
  const groups = await env.DB.prepare(`WITH assigned_groups AS (
      SELECT group_id FROM app_policy_groups WHERE subject IN (?1, ?2)
    )
    SELECT g.id, g.name, gm.external_group_id FROM directory_groups g
    LEFT JOIN scim_group_mappings gm ON gm.target_id = ?1 AND gm.group_id = g.id
    WHERE g.id IN (SELECT group_id FROM assigned_groups)
      OR (NOT EXISTS (SELECT 1 FROM assigned_groups) AND EXISTS (
        SELECT 1 FROM directory_group_members m
        JOIN scim_user_mappings um ON um.target_id = ?1 AND um.user_id = m.user_id
        JOIN "user" u ON u.id = m.user_id
        WHERE m.group_id = g.id AND (u.banned IS NULL OR u.banned = 0) AND um.external_user_id <> ''
      ))
    ORDER BY gm.synced_at, g.id LIMIT ?3`)
    .bind(targetId, app.protocolSubject, GROUP_SYNC_LIMIT)
    .all<{ id: string; name: string; external_group_id: string | null }>();

  let groupsSynced = 0;
  let groupsFailed = 0;
  for (const group of groups.results) {
    await lease.heartbeat();
    const { results: members } = await env.DB.prepare(`SELECT m.user_id, um.external_user_id AS value,
        COALESCE(NULLIF(u.username, ''), u.email) AS display
      FROM directory_group_members m
      JOIN scim_user_mappings um ON um.target_id = ? AND um.user_id = m.user_id
      JOIN "user" u ON u.id = m.user_id
      WHERE m.group_id = ? AND (u.banned IS NULL OR u.banned = 0) AND um.external_user_id <> ''
      ORDER BY m.user_id`)
      .bind(targetId, group.id).all<ScimGroupInput["members"][number] & { user_id: string }>();
    const result = await upsertScimGroup(target, { externalId: group.id, displayName: group.name,
      members: members.map(({ value, display }) => ({ value, display })) }, group.external_group_id);
    if (app.id && (result.ok || result.status !== undefined)) {
      for (const member of members) disclose(env, `app:${app.id}`, member.user_id, "scim", {
        groups: group.name, memberId: member.value, memberDisplay: member.display,
      });
    }
    if (!result.ok) {
      groupsFailed++;
      continue;
    }

    const saved = await env.DB.prepare(`INSERT INTO scim_group_mappings
        (target_id, group_id, external_group_id, display_name, synced_at)
      SELECT ?, ?, ?, ?, ? WHERE EXISTS (
        SELECT 1 FROM app_provisioning_targets WHERE slug = ? AND sync_lock = 1 AND sync_lock_owner = ?
      )
      ON CONFLICT (target_id, group_id) DO UPDATE SET external_group_id = excluded.external_group_id,
        display_name = excluded.display_name, synced_at = excluded.synced_at`)
      .bind(targetId, group.id, result.value, group.name, new Date().toISOString(), app.slug, lease.owner).run();
    if (!saved.meta.changes) throw new Error("Provisioning sync lease lost");
    groupsSynced++;
  }
  return { groupsSynced, groupsFailed };
}
