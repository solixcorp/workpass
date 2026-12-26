/**
 * Removing a user takes a second check made for that removal: the administrator asks (POST), proves
 * themselves in the window that opens, and the removal (DELETE) accepts only a proof made after the asking.
 * One asking removes one user once.
 */
import { Hono, type Context } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { ENROLL_GATE_TTL_MS, enrollGateState, getSessionMfaProof } from "../mfa/second-factor";
import { appSessionSnapshot, logoutUserFromApps } from "../oauth/app-logout";
import { turnOffScimAccounts } from "../scim/executor";
import { requireSuperAdministrator } from "../security/authorization";
import { usableSecondFactors } from "../security/step-up";
import { stepUpUiFor } from "../security/step-up-ui";
import { discardPicture } from "./picture";
import { eraseUser, removalTarget } from "./removal";

export const userRemovalRoutes = new Hono<{ Bindings: Env }>();

async function actingAdministrator(context: Context<{ Bindings: Env }>) {
  const admin = await requireSuperAdministrator(context);
  if (admin instanceof Response) return admin;
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  const token = session?.session?.token;
  if (!session || typeof token !== "string" || !token) return Response.json({ error: "Unauthorized" }, { status: 401 });
  if ((session.session as { impersonatedBy?: string | null }).impersonatedBy) {
    return Response.json({ error: "다른 사용자로 보는 중에는 삭제할 수 없어요." }, { status: 403 });
  }
  return { userId: admin.userId, session, token };
}

userRemovalRoutes.post("/users/:id/removal", async (context) => {
  context.header("Cache-Control", "no-store");
  const acting = await actingAdministrator(context);
  if (acting instanceof Response) return acting;
  const env = context.env;
  const found = await removalTarget(env, acting.userId, context.req.param("id"));
  if ("refused" in found) return context.json({ error: found.refused }, found.status);

  const state = await enrollGateState(env, acting.session);
  const methods = state.secondMode === "existing" ? [...await usableSecondFactors(env, acting.userId)] : [];
  if (state.secondMode === "existing") {
    const passkey = await env.DB.prepare('SELECT id FROM "passkey" WHERE "userId" = ? LIMIT 1').bind(acting.userId).first();
    if (passkey) methods.push("passkey");
    if (!methods.length) return context.json({ error: "본인 확인에 쓸 수 있는 인증 수단이 없어요. 보안에서 2차 인증을 먼저 등록하세요." }, 409);
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM user_removal_intents WHERE created_at < ?").bind(now - ENROLL_GATE_TTL_MS),
    env.DB.prepare(`INSERT INTO user_removal_intents (session_token, actor_user_id, target_user_id, created_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(session_token) DO UPDATE SET actor_user_id = excluded.actor_user_id,
        target_user_id = excluded.target_user_id, created_at = excluded.created_at`)
      .bind(acting.token, acting.userId, found.target.id, now),
  ]);
  const ui = await stepUpUiFor(env, acting.userId, methods);
  ui.alternatives = [{ label: "취소", action: "cancel" }];
  return context.json({ mode: state.secondMode, ui });
});

userRemovalRoutes.delete("/users/:id", async (context) => {
  context.header("Cache-Control", "no-store");
  const acting = await actingAdministrator(context);
  if (acting instanceof Response) return acting;
  const env = context.env;
  const userId = context.req.param("id");
  return auditStandaloneOperation(env, "identity.user.remove.success_or_failure", context.req.path, async () => {
    const audit = { actorUserId: acting.userId, targetUserId: userId };
    const refuse = (status: number, body: Record<string, unknown>) => ({ response: Response.json(body, { status }), ...audit });
    const found = await removalTarget(env, acting.userId, userId);
    if ("refused" in found) return refuse(found.status, { error: found.refused });
    const { target } = found;

    const unproven = { error: "본인 확인이 필요해요.", code: "verification_required" };
    const intent = await env.DB.prepare(`SELECT created_at AS createdAt FROM user_removal_intents
      WHERE session_token = ? AND actor_user_id = ? AND target_user_id = ?`)
      .bind(acting.token, acting.userId, userId).first<{ createdAt: number }>();
    if (!intent || Date.now() - intent.createdAt > ENROLL_GATE_TTL_MS) return refuse(403, unproven);
    let provenAt = 0;
    if ((await enrollGateState(env, acting.session)).secondMode === "existing") {
      const proof = await getSessionMfaProof(env, acting.token, true);
      if (proof?.userId === acting.userId) provenAt = Date.parse(proof.verifiedAt);
    } else {
      const gate = await env.DB.prepare("SELECT second_at AS secondAt FROM mfa_enroll_gates WHERE session_token = ? AND user_id = ?")
        .bind(acting.token, acting.userId).first<{ secondAt: number | null }>();
      provenAt = gate?.secondAt ?? 0;
    }
    if (!(provenAt >= intent.createdAt)) return refuse(403, unproven);

    const provisioningRefusal = async (stillOn: string[]) => {
      const { results } = await env.DB.prepare("SELECT slug, name FROM applications").all<{ slug: string; name: string }>();
      const names = stillOn.map((id) => results.find((app) => `app:${app.slug}` === id)?.name ?? "외부 계정 연동");
      return refuse(409, { error: `${names.join(", ")}의 계정 생성 또는 비활성화가 끝나지 않아 삭제하지 않았어요. 앱 계정 연동 상태를 확인한 뒤 다시 시도하세요.` });
    };
    // An account left on in a connected app could not be switched off once this one is gone.
    const stillOn = await turnOffScimAccounts(env, userId);
    if (stillOn.length) return provisioningRefusal(stillOn);

    const claimed = await env.DB.prepare("DELETE FROM user_removal_intents WHERE session_token = ? AND target_user_id = ? AND created_at = ?")
      .bind(acting.token, userId, intent.createdAt).run();
    if (!claimed.meta.changes) return refuse(403, unproven);
    const snapshot = await appSessionSnapshot(env, userId).catch(() => undefined);
    try {
      const blocked = await eraseUser(env, target, acting.userId);
      if (blocked.length) return provisioningRefusal(blocked);
    } catch (error) {
      // Another administrator was removed or demoted in the meantime: the trigger keeps the last one.
      if (error instanceof Error && /last active admin|last[_ ]admin/i.test(error.message)) {
        return refuse(409, { error: "마지막 관리자는 삭제할 수 없어요." });
      }
      throw error;
    }
    const apps = snapshot ? await logoutUserFromApps(env, userId, { reason: "user_removal", snapshot }) : null;
    await discardPicture(env, userId, target.image);
    return {
      response: Response.json({ removed: true, appsNotTold: apps?.apps.filter((app) => app.status === "failed").map((app) => app.applicationName) ?? [] }),
      ...audit,
      // The row is gone; the trail keeps who it was.
      eventContext: { email: target.email, name: target.name },
    };
  });
});
