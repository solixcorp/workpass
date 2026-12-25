import { Hono } from "hono";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { auditStandaloneOperation, insertAuditEvent } from "../audit/store";
import { getApplication } from "../applications/store";
import { protocolSubject } from "../applications/integration-routes";
import { externalOrganizationAllows } from "../accounts/external-access";
import { evaluateAppAccess, loadAppAccessPolicy } from "../access/policies";
import { validScimTargetUrl } from "../scim/client";
import { sealString, unsealString } from "../crypto/sealed";
import { createScimOperation, expireScimLeases } from "../scim/operations";
import { executeScimOperation } from "../scim/executor";
import { ensureScimGroupSyncSchema, syncScimGroups } from "../scim/group-sync";
import { ensureScimOauthSchema, oauthAad, resolveProvisioningBearerToken, type ProvisioningCredentialTarget } from "../scim/oauth-token";

export const provisioningRoutes = new Hono<{ Bindings: Env }>();
provisioningRoutes.use("*", async (c, next) => {
  await next();
  if (/^\/api\/admin\/applications\/[^/]+\/provisioning(?:\/|$)/.test(c.req.path)) c.header("Cache-Control", "no-store");
});

interface Target extends ProvisioningCredentialTarget { slug: string; base_url: string; sealed_token: string; enabled: number; sync_groups: number; last_test_at: string | null; last_test_ok: number | null; last_sync_at: string | null; sync_cursor: string | null; sync_lock: number; sync_lock_owner: string | null; sync_lock_at: string | null }
const load = (env: Env, slug: string) => env.DB.prepare("SELECT * FROM app_provisioning_targets WHERE slug = ?").bind(slug).first<Target>();
const leaseCutoff = () => new Date(Date.now() - 5 * 60_000).toISOString();

/** Reject IP literals except public IPv4. DNS resolution and rebinding require network-level controls; see docs/operations/scim-provisioning-security.md. */
export function validProvisioningUrl(value: string, allowLoopbackHttp = false): boolean {
  return validScimTargetUrl(value, allowLoopbackHttp);
}

/**
 * The bearer token is sealed for one slug AND one destination origin, so a
 * stored token can only ever be opened for the server it was entered for.
 * Rows sealed before the origin was bound open under the slug-only AAD and
 * are re-sealed on the next write.
 */
const tokenAad = (slug: string, baseUrl: string) => `provisioning:${slug}:${new URL(baseUrl).origin}`;

async function openToken(env: Env, slug: string, target: Pick<Target, "base_url" | "sealed_token">): Promise<{ token: string; legacy: boolean }> {
  try {
    return { token: await unsealString(env, target.sealed_token, tokenAad(slug, target.base_url)), legacy: false };
  } catch {
    return { token: await unsealString(env, target.sealed_token, `provisioning:${slug}`), legacy: true };
  }
}

/** Upgrade a legacy envelope in place; best effort, the next write retries. */
async function resealLegacy(env: Env, slug: string, target: Pick<Target, "base_url" | "sealed_token">, token: string): Promise<void> {
  const sealed = await sealString(env, token, tokenAad(slug, target.base_url));
  await env.DB.prepare("UPDATE app_provisioning_targets SET sealed_token = ? WHERE slug = ? AND sealed_token = ? AND base_url = ?")
    .bind(sealed, slug, target.sealed_token, target.base_url).run();
}

async function view(env: Env, slug: string) {
  const targetId = `app:${slug}`;
  const [target, rows, groupCount] = await Promise.all([
    load(env, slug),
    env.DB.prepare("SELECT status, COUNT(*) AS count FROM scim_operations WHERE target_id = ? GROUP BY status").bind(targetId).all<{ status: string; count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM scim_group_mappings WHERE target_id = ?").bind(targetId).first<number>("count"),
  ]);
  const counts: Record<string, number> = { pending: 0, in_progress: 0, succeeded: 0, failed: 0, outcome_unknown: 0 };
  for (const row of rows.results) counts[row.status] = row.count;
  const url = target ? new URL(target.base_url) : null;
  return {
    configured: !!target,
    enabled: target?.enabled === 1,
    baseUrl: url ? `${url.origin}${url.pathname}` : null,
    baseUrlHost: url?.hostname ?? null,
    tokenSet: !!target?.sealed_token,
    authMode: target?.auth_mode ?? "bearer",
    oauthTokenUrl: target?.oauth_token_url ?? null,
    oauthClientId: target?.oauth_client_id ?? null,
    oauthSecretSet: !!target?.oauth_sealed_secret,
    oauthScope: target?.oauth_scope ?? null,
    lastTestAt: target?.last_test_at ?? null,
    lastTestOk: target?.last_test_ok == null ? null : target.last_test_ok === 1,
    counts,
    lastSyncAt: target?.last_sync_at ?? null,
    syncRunning: !!(target?.sync_lock === 1 && target.sync_lock_at && target.sync_lock_at >= leaseCutoff()),
    canStoreSecrets: !!env.AEAD_SEALING_KEY,
    syncGroups: target?.sync_groups === 1,
    groupCount: groupCount ?? 0,
  };
}

provisioningRoutes.get("/applications/:slug/provisioning", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const slug = c.req.param("slug"); if (!await getApplication(c.env, slug)) return c.json({ error: "Application not found" }, 404);
  await ensureScimGroupSyncSchema(c.env);
  await ensureScimOauthSchema(c.env);
  return c.json(await view(c.env, slug));
});

provisioningRoutes.put("/applications/:slug/provisioning", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const slug = c.req.param("slug"); if (!await getApplication(c.env, slug)) return c.json({ error: "Application not found" }, 404);
  await ensureScimGroupSyncSchema(c.env);
  await ensureScimOauthSchema(c.env);
  const body = await c.req.json().catch(() => null) as { baseUrl?: unknown; bearerToken?: unknown; enabled?: unknown; syncGroups?: unknown; authMode?: unknown; oauthTokenUrl?: unknown; oauthClientId?: unknown; clientSecret?: unknown; oauthClientSecret?: unknown; oauthScope?: unknown } | null;
  const previous = await load(c.env, slug);
  const allowLoopbackHttp = c.env.SCIM_DEV_LOOPBACK_TARGET === "true";
  const mode = body?.authMode ?? "bearer";
  const clientSecret = body?.clientSecret ?? body?.oauthClientSecret;
  if (
    (mode !== "bearer" && mode !== "oauth2") ||
    typeof body?.baseUrl !== "string" || body.baseUrl.length > 2048 || !validProvisioningUrl(body.baseUrl, allowLoopbackHttp) ||
    typeof body.enabled !== "boolean" || (body.syncGroups !== undefined && typeof body.syncGroups !== "boolean") ||
    (body.bearerToken !== undefined && (typeof body.bearerToken !== "string" || !body.bearerToken.trim() || body.bearerToken.length > 4096 || /[\u0000-\u0020\u007f]/.test(body.bearerToken))) ||
    (mode === "bearer" && (!previous || previous.auth_mode === "oauth2" || !previous.sealed_token) && body.bearerToken === undefined) ||
    (mode === "oauth2" && (typeof body.oauthTokenUrl !== "string" || body.oauthTokenUrl.length > 2048 || !validProvisioningUrl(body.oauthTokenUrl, allowLoopbackHttp) || typeof body.oauthClientId !== "string" || !body.oauthClientId.trim() || body.oauthClientId.length > 1024 || (body.oauthScope !== undefined && body.oauthScope !== null && (typeof body.oauthScope !== "string" || body.oauthScope.length > 2048)) || (clientSecret !== undefined && (typeof clientSecret !== "string" || !clientSecret || clientSecret.length > 4096)) || (clientSecret === undefined && (!previous?.oauth_sealed_secret || previous.auth_mode !== "oauth2"))))
  ) return c.json({ error: "설정을 확인해 주세요." }, 400);
  // Keeping the stored token while pointing it somewhere else would hand the
  // token to the new server; a new destination needs its own token.
  if (mode === "bearer" && body.bearerToken === undefined && previous && new URL(previous.base_url).origin !== new URL(body.baseUrl).origin) {
    return c.json({ error: "주소의 서버가 바뀌면 베어러 토큰을 다시 입력해야 해요." }, 400);
  }
  if (mode === "oauth2" && clientSecret === undefined && previous && (new URL(previous.base_url).origin !== new URL(body.baseUrl).origin || !previous.oauth_token_url || new URL(previous.oauth_token_url).origin !== new URL(body.oauthTokenUrl as string).origin)) return c.json({ error: "서버가 바뀌면 클라이언트 비밀값을 다시 입력해야 해요." }, 400);
  if ((body.bearerToken !== undefined || clientSecret !== undefined) && !c.env.AEAD_SEALING_KEY) return c.json({ error: "서버에 AEAD_SEALING_KEY가 설정되어 있지 않아 비밀값을 저장할 수 없습니다. 배포 설정에 키를 먼저 넣으세요." }, 409);
  let sealed: string;
  if (mode === "oauth2") {
    sealed = "";
  } else if (typeof body.bearerToken === "string") {
    sealed = await sealString(c.env, body.bearerToken, tokenAad(slug, body.baseUrl));
  } else {
    // Same origin (checked above): carry the token over, re-sealed for the
    // new URL's origin so a legacy envelope is upgraded on this write.
    try {
      sealed = await sealString(c.env, (await openToken(c.env, slug, previous!)).token, tokenAad(slug, body.baseUrl));
    } catch {
      sealed = previous!.sealed_token;
    }
  }
  const oauthSecret = mode === "oauth2" ? (typeof clientSecret === "string" ? await sealString(c.env, clientSecret, oauthAad(slug, body.baseUrl, body.oauthTokenUrl as string)) : previous!.oauth_sealed_secret!) : null;
  return auditStandaloneOperation(c.env, "app.provisioning.update", c.req.path, async () => {
    const now = new Date().toISOString();
    const syncGroups = body.syncGroups === undefined ? null : Number(body.syncGroups);
    await c.env.DB.prepare(`INSERT INTO app_provisioning_targets (slug, base_url, sealed_token, enabled, sync_groups, created_at, updated_at, auth_mode, oauth_token_url, oauth_client_id, oauth_sealed_secret, oauth_scope)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(slug) DO UPDATE SET base_url=excluded.base_url, sealed_token=excluded.sealed_token,
        enabled=excluded.enabled, sync_groups=COALESCE(?, app_provisioning_targets.sync_groups),
        updated_at=excluded.updated_at, last_test_at=NULL, last_test_ok=NULL, auth_mode=excluded.auth_mode,
        oauth_token_url=excluded.oauth_token_url, oauth_client_id=excluded.oauth_client_id,
        oauth_sealed_secret=excluded.oauth_sealed_secret, oauth_scope=excluded.oauth_scope,
        oauth_cached_token_sealed=NULL, oauth_token_expires_at=NULL`)
      .bind(slug, body.baseUrl, sealed, body.enabled ? 1 : 0, syncGroups ?? Number(previous?.sync_groups === 1), now, now,
        mode, mode === "oauth2" ? body.oauthTokenUrl : null, mode === "oauth2" ? body.oauthClientId : null, oauthSecret,
        mode === "oauth2" ? (body.oauthScope || null) : null, syncGroups).run();
    return { response: Response.json(await view(c.env, slug)), actorUserId: admin.userId, targetUserId: slug };
  });
});

provisioningRoutes.delete("/applications/:slug/provisioning", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const slug = c.req.param("slug"); if (!await getApplication(c.env, slug)) return c.json({ error: "Application not found" }, 404);
  await ensureScimGroupSyncSchema(c.env);
  await ensureScimOauthSchema(c.env);
  return auditStandaloneOperation(c.env, "app.provisioning.delete", c.req.path, async () => {
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM scim_group_mappings WHERE target_id = ?").bind(`app:${slug}`),
      c.env.DB.prepare("DELETE FROM app_provisioning_targets WHERE slug = ?").bind(slug),
    ]);
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId, targetUserId: slug };
  });
});

provisioningRoutes.post("/applications/:slug/provisioning/test", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureScimOauthSchema(c.env);
  const slug = c.req.param("slug"); const target = await load(c.env, slug); if (!target) return c.json({ error: "설정이 없습니다." }, 404);
  return auditStandaloneOperation(c.env, "app.provisioning.test", c.req.path, async () => {
    let outcome: { ok: boolean; httpStatus?: number; error?: string };
    try {
      if (!validProvisioningUrl(target.base_url, c.env.SCIM_DEV_LOOPBACK_TARGET === "true")) throw new Error("Invalid target");
      const token = await resolveProvisioningBearerToken(c.env, slug, target, c.env.SCIM_DEV_LOOPBACK_TARGET === "true");
      if (target.auth_mode !== "oauth2") { const opened = await openToken(c.env, slug, target); if (opened.legacy) await resealLegacy(c.env, slug, target, opened.token).catch(() => undefined); }
      const url = new URL(target.base_url); url.pathname = `${url.pathname.replace(/\/+$/, "")}/ServiceProviderConfig`;
      const response = await fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: "application/scim+json" }, redirect: "manual", signal: AbortSignal.timeout(8000) });
      outcome = response.ok ? { ok: true, httpStatus: response.status } : { ok: false, httpStatus: response.status, error: "SCIM 서버가 요청을 거부했습니다." };
    } catch { outcome = { ok: false, error: "SCIM 서버에 연결하지 못했습니다." }; }
    await c.env.DB.prepare("UPDATE app_provisioning_targets SET last_test_at = ?, last_test_ok = ? WHERE slug = ?").bind(new Date().toISOString(), outcome.ok ? 1 : 0, slug).run();
    return { response: Response.json(outcome), actorUserId: admin.userId, targetUserId: slug };
  });
});

provisioningRoutes.post("/applications/:slug/provisioning/sync", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureScimGroupSyncSchema(c.env);
  await ensureScimOauthSchema(c.env);
  const slug = c.req.param("slug"); const target = await load(c.env, slug); if (!target || !target.enabled) return c.json({ error: "활성화된 설정이 없습니다." }, 409);
  return auditStandaloneOperation(c.env, "app.provisioning.sync", c.req.path, async () => {
    const owner = crypto.randomUUID();
    const previous = await load(c.env, slug);
    const cutoff = leaseCutoff();
    const locked = previous && await c.env.DB.prepare(`UPDATE app_provisioning_targets SET sync_lock = 1, sync_lock_owner = ?, sync_lock_at = ?
      WHERE slug = ? AND enabled = 1 AND sync_lock = ? AND sync_lock_owner IS ? AND sync_lock_at IS ?
      AND (sync_lock = 0 OR sync_lock_at IS NULL OR sync_lock_at < ?)`)
      .bind(owner, new Date().toISOString(), slug, previous.sync_lock, previous.sync_lock_owner, previous.sync_lock_at, cutoff).run();
    if (!locked?.meta.changes) return { response: Response.json({ error: "이미 동기화가 진행 중입니다. 잠시 뒤 다시 시도하세요." }, { status: 409 }), actorUserId: admin.userId, targetUserId: slug };
    try {
      if (previous!.sync_lock === 1) await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: admin.userId, target_user_id: slug, event_type: "app.provisioning.sync_lease_taken_over", outcome: "success", request_path: c.req.path });
      const heartbeat = async () => {
        const renewed = await c.env.DB.prepare("UPDATE app_provisioning_targets SET sync_lock_at = ? WHERE slug = ? AND sync_lock = 1 AND sync_lock_owner = ? AND sync_lock_at >= ?")
          .bind(new Date().toISOString(), slug, owner, leaseCutoff()).run();
        if (!renewed.meta.changes) throw new Error("Provisioning sync lease lost");
      };
      await expireScimLeases(c.env, { targetId: `app:${slug}` });
      const fresh = await load(c.env, slug); if (!fresh) throw new Error("Target removed");
      const token = await resolveProvisioningBearerToken(c.env, slug, fresh, c.env.SCIM_DEV_LOOPBACK_TARGET === "true");
      if (fresh.auth_mode !== "oauth2") { const opened = await openToken(c.env, slug, fresh); if (opened.legacy) await resealLegacy(c.env, slug, fresh, opened.token).catch(() => undefined); }
      const targetId = `app:${slug}`;
      const remote = { baseUrl: fresh.base_url, bearerToken: token, allowLoopbackHttp: c.env.SCIM_DEV_LOOPBACK_TARGET === "true" };
      const app = await getApplication(c.env, slug);
      const policy = await loadAppAccessPolicy(c.env, targetId);
      const users = await c.env.DB.prepare('SELECT id, banned FROM "user" WHERE id > ? ORDER BY id LIMIT 50').bind(fresh.sync_cursor ?? "").all<{ id: string; banned: number | null }>();
      let succeeded = 0; let failed = 0;
      for (const user of users.results) {
        await heartbeat();
        const mapping = await c.env.DB.prepare("SELECT 1 FROM scim_user_mappings WHERE target_id = ? AND user_id = ?").bind(targetId, user.id).first();
        const allowed = !!app?.enabled && (user.banned === null || user.banned === 0) &&
          await externalOrganizationAllows(c.env, user.id, targetId) &&
          (!policy || (await evaluateAppAccess(c.env, policy, user.id)).allowed);
        if (!allowed && !mapping) continue;
        const operation = await createScimOperation(c.env, { targetId, userId: user.id, operation: allowed ? (mapping ? "update" : "create") : "deactivate" });
        if (!operation) { failed++; continue; }
        try { if (await executeScimOperation(c.env, { targetId, target: remote, applicationId: app?.id }, operation)) succeeded++; else failed++; }
        catch { failed++; /* retain the open operation for reconciliation */ }
      }
      const groups = app && fresh.sync_groups === 1
        ? await syncScimGroups(c.env, { slug, id: app.id, protocolSubject: protocolSubject(app) }, remote, { owner, heartbeat })
        : { groupsSynced: 0, groupsFailed: 0 };
      await heartbeat();
      const cursor = users.results.at(-1)?.id ?? fresh.sync_cursor ?? "";
      const rest = await c.env.DB.prepare('SELECT COUNT(*) AS count FROM "user" WHERE id > ?').bind(cursor).first<{ count: number }>();
      const remaining = rest?.count ?? 0;
      const saved = await c.env.DB.prepare("UPDATE app_provisioning_targets SET sync_cursor = ?, last_sync_at = ? WHERE slug = ? AND sync_lock = 1 AND sync_lock_owner = ? AND sync_lock_at >= ?").bind(remaining ? cursor : null, new Date().toISOString(), slug, owner, leaseCutoff()).run();
      if (!saved.meta.changes) throw new Error("Provisioning sync lease lost");
      return { response: Response.json({ processed: users.results.length, succeeded, failed, remaining, ...groups }), actorUserId: admin.userId, targetUserId: slug };
    } finally { await c.env.DB.prepare("UPDATE app_provisioning_targets SET sync_lock = 0, sync_lock_owner = NULL, sync_lock_at = NULL WHERE slug = ? AND sync_lock_owner = ?").bind(slug, owner).run(); }
  });
});
