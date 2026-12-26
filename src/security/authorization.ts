/**
 * Shared role-based authorization for cookie-authenticated administrator
 * surfaces. Every privileged route uses this single helper so the gating
 * cannot drift between modules: unauthenticated callers get 401, callers
 * without the platform admin role get 403, and state-changing requests must
 * arrive from the exact configured browser origin (ordinary same-origin GET
 * navigations carry no Origin header, so reads skip the origin check).
 */

import type { Context } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { getStepUpChallenge, usableSecondFactors } from "./step-up";
import { getSessionMfaProof, type MfaCheckedSession } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa } from "../mfa/policy";
import { LEGACY_WORKPASS_CLIENT_ID } from "../auth/workpass";
import { userIsActive } from "./issuance-guard";
import { enforceAuthenticatedSessionGeoBinding } from "./session-geo-binding";
import { canAccessAdminSurface, enforceDelegatedTargetGuard, parseAdminRoles } from "./delegated-rbac";
import { noteAuditAdministrator, noteAuditSession } from "../audit/request-context";
import { administratorReauthRequired } from "./session-policy";
import { hasApprovalDevice } from "../mfa/push-store";

export function requireSameOrigin(context: Context<{ Bindings: Env }>): Response | null {
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) {
    return Response.json({ error: "Invalid origin" }, { status: 403 });
  }
  return null;
}

export async function administratorMfaAllowed(env: Env, session: MfaCheckedSession & { user: { id: string; role?: unknown } }): Promise<boolean> {
  const token = session.session?.token;
  if (typeof token !== "string" || !token || token.length > 512) return false;
  try {
    const challenge = await getStepUpChallenge(env, token, true);
    if (challenge.state === "pending" || challenge.state === "expired") return false;
    const proof = await getSessionMfaProof(env, token, true);
    if (proof?.userId === session.user.id && proof.methods.some((method) => method !== "passkey")) return true;
    if (heldSecondFactors(await usableSecondFactors(env, session.user.id)).length > 0) return false;
    if (proof?.userId === session.user.id && proof.methods.includes("passkey") && await hasApprovalDevice(env, session.user.id)) return false;
    const id = await env.DB.prepare("SELECT value FROM app_settings WHERE key = ?")
      .bind("workpass.client_id").first<{ value: string }>();
    const policy = await env.DB.prepare("SELECT require_mfa FROM app_access_policies WHERE subject = ?")
      .bind(`oidc:${id?.value ?? LEGACY_WORKPASS_CLIENT_ID}`).first<{ require_mfa: number }>();
    return !userMustUseMfa(env, session.user) && policy?.require_mfa !== 1;
  } catch {
    return false;
  }
}

/**
 * Guard an administrator surface. Returns the acting administrator's user ID,
 * or a rejection Response (401 unauthenticated, 403 role or origin) that the
 * caller returns immediately.
 */
export async function requireAdministrator(
  context: Context<{ Bindings: Env }>,
): Promise<{ userId: string; roles: string[] } | Response> {
  return requireAdminRole(context, false);
}

export async function requireSuperAdministrator(
  context: Context<{ Bindings: Env }>,
): Promise<{ userId: string } | Response> {
  return requireAdminRole(context, true);
}

async function requireAdminRole(context: Context<{ Bindings: Env }>, superOnly: boolean): Promise<{ userId: string; roles: string[] } | Response> {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  // A deactivated account is treated as signed out even if a session row
  // survived the ban (defence in depth behind the ban trigger).
  if (!session || !(await userIsActive(context.env, session.user.id).catch(() => false))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  const geoViolation = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
  if (geoViolation) return geoViolation;
  const role = (session.user as typeof session.user & { role?: unknown }).role;
  const roles = parseAdminRoles(role);
  if (!roles.includes("admin") && (superOnly || !roles.some((value) => ["auditor", "helpdesk", "app_admin"].includes(value)))) {
    return Response.json({ error: "Forbidden" }, { status: 403 });
  }
  const stale = administratorReauthRequired(session.session);
  if (stale) return stale;
  if (!await administratorMfaAllowed(context.env, session)) {
    return Response.json({ error: "Additional verification is required" }, { status: 403 });
  }
  const mutating = context.req.method !== "GET";
  if (mutating) {
    const rejection = requireSameOrigin(context);
    if (rejection) return rejection;
  }
  if (!roles.includes("admin")) {
    if (!canAccessAdminSurface(roles, context.req.method, new URL(context.req.url).pathname)) {
      return Response.json({ error: "Forbidden" }, { status: 403 });
    }
    const rejection = await enforceDelegatedTargetGuard(context, roles);
    if (rejection) return rejection;
  }
  noteAuditSession({ id: session.user.id, role }, session.session);
  noteAuditAdministrator();
  return { userId: session.user.id, roles };
}
