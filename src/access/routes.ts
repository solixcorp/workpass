/**
 * Administrator routes for the application access-policy engine: policy
 * definitions, group bindings and the per-subject issuance activity view.
 */

import { Hono } from "hono";
import { requireAdministrator } from "../security/authorization";
import type { Env } from "../env";
import { auditStandaloneOperation } from "../audit/store";
import { loadAppAccessPolicy, upsertAppAccessPolicy, validateAppAccessPolicy, validMfaMaxAge } from "./policies";
import { withdrawOidcAccess } from "../db/oidc-offboarding";
import { availableAppMfaMethods } from "../mfa/app-methods";

export const accessPolicyRoutes = new Hono<{ Bindings: Env }>();

accessPolicyRoutes.get("/app-access-policies", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const rows = await context.env.DB.prepare(
    `SELECT subject, allowed_methods AS allowedMethods, session_ttl_seconds AS sessionTtlSeconds,
            bypass_window_seconds AS bypassWindowSeconds, enforcement_mode AS enforcementMode,
            require_mfa AS requireMfaRaw, mfa_methods AS mfaMethodsRaw, mfa_max_age_seconds AS mfaMaxAgeSeconds,
            required_account AS requiredAccount, updated_at AS updatedAt
     FROM app_access_policies ORDER BY subject ASC LIMIT 200`,
  ).all<{ subject: string; allowedMethods: string; sessionTtlSeconds: number | null; bypassWindowSeconds: number; enforcementMode: string; updatedAt: string; requiredAccount: string | null; mfaMaxAgeSeconds: number | null }>();
  const subjects = rows.results.map((row) => row.subject);
  const groupIdsBySubject = new Map<string, string[]>();
  for (const subject of subjects) groupIdsBySubject.set(subject, []);
  if (subjects.length > 0) {
    const groups = await context.env.DB.prepare(
      `SELECT subject, group_id FROM app_policy_groups
       WHERE subject IN (
         SELECT subject FROM app_access_policies ORDER BY subject ASC LIMIT 200
       )`,
    ).all<{ subject: string; group_id: string }>();
    for (const group of groups.results) {
      groupIdsBySubject.get(group.subject)?.push(group.group_id);
    }
  }
  const policies = rows.results.map((row) => ({
    ...row,
    requireMfa: (row as { requireMfaRaw?: number }).requireMfaRaw === 1,
    mfaMethods: ((row as { mfaMethodsRaw?: string }).mfaMethodsRaw || "").split(",").filter(Boolean),
    groups: groupIdsBySubject.get(row.subject) ?? [],
    enforcementMode: row.enforcementMode,
  }));
  return context.json({ policies, availableMfaMethods: await availableAppMfaMethods(context.env) });
});

accessPolicyRoutes.put("/app-access-policies", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON body" }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  const subject = typeof value.subject === "string" ? value.subject : "";
  const allowedMethods = typeof value.allowedMethods === "string" ? value.allowedMethods : "password,passkey";
  const sessionTtlSeconds = typeof value.sessionTtlSeconds === "number" ? value.sessionTtlSeconds : null;
  const bypassWindowSeconds = typeof value.bypassWindowSeconds === "number" ? value.bypassWindowSeconds : 28800;
  const enforcementMode = value.enforcementMode === "observe" ? "observe" : "enforce";
  const requireMfa = value.requireMfa === true;
  const maxAge = value.mfaMaxAgeSeconds;
  if (maxAge !== undefined && !validMfaMaxAge(maxAge)) {
    return context.json({ error: "MFA maximum age must be null, 0, or 60 to 86400 seconds" }, 400);
  }
  if (value.mfaMethods !== undefined && (!Array.isArray(value.mfaMethods) || value.mfaMethods.some((m) => typeof m !== "string"))) {
    return context.json({ error: "2차 인증 방법은 목록이어야 합니다." }, 400);
  }
  const mfaMethods = (value.mfaMethods as string[] | undefined) ?? [];
  const groups = Array.isArray(value.groups) ? value.groups.filter((g): g is string => typeof g === "string" && g.length <= 128) : [];
  const requiredAccount = typeof value.requiredAccount === "string" && value.requiredAccount.length > 0 && value.requiredAccount.length <= 64
    ? value.requiredAccount
    : null;
  const subjectPattern = /^(saml|oidc|wsfed|swa|app):[A-Za-z0-9_.:\/-]{1,2000}$/;
  if (!subjectPattern.test(subject)) {
    return context.json({ error: 'subject must be "saml:<entityId>", "oidc:<clientId>", "wsfed:<realm>", "swa:<origin>", "app:<slug>" or "bookmark:<slug>"' }, 400);
  }
  const { upsertAppAccessPolicy } = await import("./policies");
  const policy = {
    subject,
    allowedMethods,
    sessionTtlSeconds,
    bypassWindowSeconds,
    enforcementMode: enforcementMode as "enforce" | "observe",
    requireMfa,
    mfaMaxAgeSeconds: maxAge,
    mfaMethods: [...new Set(mfaMethods)],
    groups,
    requiredAccount,
  };
  try {
    validateAppAccessPolicy(policy);
    // A change that can narrow who gets an OIDC client also drops its tokens
    // and stored consent, so a removed user is not handed a new code without
    // asking. Done first so a failure cannot leave the old grants behind.
    const before = await loadAppAccessPolicy(context.env, subject);
    const narrows = !before || before.enforcementMode !== policy.enforcementMode ||
      before.requiredAccount !== policy.requiredAccount ||
      [...before.groups].sort().join("\n") !== [...new Set(policy.groups)].sort().join("\n");
    if (subject.startsWith("oidc:") && narrows) await withdrawOidcAccess(context.env, subject.slice(5));
    await upsertAppAccessPolicy(context.env, policy, admin.userId);
    if (maxAge === undefined) policy.mfaMaxAgeSeconds = (await loadAppAccessPolicy(context.env, subject))?.mfaMaxAgeSeconds ?? null;
  } catch (error) {
    return context.json({ error: error instanceof Error ? error.message : "Invalid policy" }, 400);
  }
  return auditStandaloneOperation(context.env, "access.policy.update", "/api/admin/app-access-policies", async () => ({
    response: Response.json({ policy }),
    actorUserId: admin.userId,
    targetUserId: subject,
    eventContext: policy.requireMfa ? { mfaMethods: policy.mfaMethods } : undefined,
  }));
});

accessPolicyRoutes.delete("/app-access-policies/:subject", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const subject = context.req.param("subject");
  if (!subject || subject.length > 2020) return context.json({ error: "Invalid policy" }, 404);
  const existing = await loadAppAccessPolicy(context.env, decodeURIComponent(subject));
  if (!existing) return context.json({ error: "Policy not found" }, 404);
  return auditStandaloneOperation(context.env, "access.policy.delete", context.req.path, async () => {
    let removed = 0;
    try {
      const result = await context.env.DB.prepare("DELETE FROM app_access_policies WHERE subject = ?").bind(existing.subject).run();
      removed = result.meta.changes;
      await context.env.DB.prepare("DELETE FROM app_policy_groups WHERE subject = ?").bind(existing.subject).run();
    } catch {
      removed = 0;
    }
    return {
      response: removed === 1 ? Response.json({ deleted: true }) : Response.json({ error: "Policy not found" }, { status: 404 }),
      actorUserId: admin.userId,
      targetUserId: existing.subject,
    };
  });
});

/** The issuance activity for one subject (admin; visibility + review). */
accessPolicyRoutes.get("/app-access-policies/:subject/activity", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const subject = context.req.param("subject");
  const rows = await context.env.DB.prepare(
    `SELECT user_id AS userId, issued_at AS issuedAt, enforcement_mode AS enforcementMode, method
     FROM app_issuance_history WHERE subject = ? ORDER BY issued_at DESC LIMIT 500`,
  ).bind(subject).all<{ userId: string; issuedAt: string; enforcementMode: string; method: string | null }>();
  return context.json({ subject, activity: rows.results });
});
