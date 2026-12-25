/**
 * SWA routes: the administrator application lifecycle and the user-triggered
 * grant authority. Applications never receive application credentials from
 * the IdP; grants are the signed-in user's own authorization to be signed in
 * automatically at a registered origin.
 */

import { Hono } from "hono";
import { gateAppOpening, sessionSatisfiesAppMfa } from "../access/app-opening";
import { getApplication } from "../applications/store";
import { recordAppActivity } from "../applications/activity-store";
import { redirectToSignIn } from "../pages/sso-login";
import type { Context } from "hono";
import { requireAdministrator } from "../security/authorization";
import type { Env } from "../env";
import { externalOrganizationAllows } from "../accounts/external-access";
import { createAuth } from "../auth/config";
import {
  evaluateAppAccess,
  hasRecentAppIssuance,
  loadAppAccessPolicy,
  policyTtlSeconds,
} from "../access/policies";
import { auditStandaloneOperation } from "../audit/store";
import { sessionSatisfiesBaselineMfa } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa } from "../mfa/policy";
import { issuanceAllowed } from "../security/issuance-guard";
import { usableSecondFactors } from "../security/step-up";
import { locationForApp } from "../security/location-gate";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import {
  createSwaApplication,
  getEnabledSwaApplicationByOrigin,
  getSwaApplication,
  issueSwaGrant,
  setSwaApplicationEnabled,
  validateSwaApplication,
} from "./applications";

export const SWA_PREFIX = "/api/swa";

const GENERIC_REJECTION = "The request cannot be processed";

export const swaAdminRoutes = new Hono<{ Bindings: Env }>();

swaAdminRoutes.get("/swa-applications", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const result = await context.env.DB.prepare(
    "SELECT id, name, origin, enabled FROM swa_applications ORDER BY id ASC LIMIT 200",
  ).all<{ id: string; name: string; origin: string; enabled: number }>();
  return context.json({
    applications: result.results.map((row) => ({ ...row, enabled: row.enabled === 1 })),
  });
});

swaAdminRoutes.post("/swa-applications", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON body" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return context.json({ error: "Invalid body" }, 400);
  const value = body as Record<string, unknown>;
  if (typeof value.name !== "string" || typeof value.origin !== "string") {
    return context.json({ error: "name and origin are required" }, 400);
  }
  const application = { id: crypto.randomUUID(), name: value.name, origin: value.origin };
  try { validateSwaApplication({ ...application, enabled: false }); } catch { return context.json({ error: "Invalid SWA application" }, 400); }
  return auditStandaloneOperation(context.env, "swa.application.create", "/api/admin/swa-applications", async () => {
    const inserted = await createSwaApplication(context.env, { ...application, createdBy: actor.userId });
    return {
      response: inserted
        ? Response.json({ application: { ...application, enabled: false } }, { status: 201 })
        : Response.json({ error: "An application with this origin already exists" }, { status: 409 }),
      actorUserId: actor.userId,
    };
  });
});

swaAdminRoutes.post("/swa-applications/:id/enable", async (context) => {
  return withApplication(context, "swa.application.enable", true);
});

swaAdminRoutes.post("/swa-applications/:id/disable", async (context) => {
  return withApplication(context, "swa.application.disable", false);
});

swaAdminRoutes.delete("/swa-applications/:id", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid application" }, 400);
  return auditStandaloneOperation(context.env, "swa.application.delete", context.req.path, async () => {
    const application = await getSwaApplication(context.env, id);
    if (!application) return { response: Response.json({ error: "Application not found" }, { status: 404 }), actorUserId: actor.userId };
    if (application.enabled) {
      return { response: Response.json({ error: "Disable the application before deleting it" }, { status: 409 }), actorUserId: actor.userId, targetUserId: id };
    }
    const removed = await context.env.DB.prepare(
      "DELETE FROM swa_applications WHERE id = ? AND enabled = 0",
    ).bind(id).run();
    return {
      response: removed.meta.changes > 0
        ? Response.json({ deleted: true })
        : Response.json({ error: "Application not found" }, { status: 404 }),
      actorUserId: actor.userId,
      targetUserId: id,
      eventContext: { targetName: application.name },
    };
  });
});

swaAdminRoutes.get("/swa-applications/:id/grants", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Application not found" }, 404);
  const application = await getSwaApplication(context.env, id);
  if (!application) return context.json({ error: "Application not found" }, 404);
  const grants = await context.env.DB.prepare(
    `SELECT nonce, user_id AS userId, created_at AS createdAt, expires_at AS expiresAt,
            consumed_at IS NOT NULL AS consumed
     FROM swa_grants WHERE application_id = ? ORDER BY created_at DESC LIMIT 500`,
  ).bind(id).all<{ nonce: string; userId: string; createdAt: string; expiresAt: string; consumed: number }>();
  return context.json({
    grants: grants.results.map((grant) => ({ ...grant, nonce: `${grant.nonce.slice(0, 6)}…`, consumed: grant.consumed === 1 })),
  });
});

async function withApplication(
  context: Context<{ Bindings: Env }>,
  eventType: string,
  enabled: boolean,
): Promise<Response> {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid application" }, 400);
  const application = await getSwaApplication(context.env, id);
  if (!application) return context.json({ error: "Application not found" }, 404);
  return auditStandaloneOperation(context.env, eventType, context.req.path, async () => {
    const changed = await setSwaApplicationEnabled(context.env, id, enabled);
    return {
      response: changed
        ? Response.json({ application: { id: application.id, name: application.name, origin: application.origin, enabled } })
        : Response.json({ error: "Application not found" }, { status: 404 }),
      actorUserId: actor.userId,
      targetUserId: id,
    };
  });
}

export const swaUserRoutes = new Hono<{ Bindings: Env }>();

swaAdminRoutes.post("/swa-revocations", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON body" }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  const userId = typeof value.userId === "string" ? value.userId : "";
  if (userId.length === 0 || userId.length > 128) return context.json({ error: "Invalid body" }, 400);
  return auditStandaloneOperation(context.env, "swa.grants.revoked", "/api/admin/swa-revocations", async () => {
    const now = new Date().toISOString();
    const burned = await context.env.DB.prepare(
      "UPDATE swa_grants SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL AND expires_at > ?",
    ).bind(now, userId, now).run();
    return {
      response: Response.json({ revoked: burned.meta.changes }),
      actorUserId: actor.userId,
      targetUserId: userId,
    };
  });
});

async function grantForApp(context: Context<{ Bindings: Env }>, launch: boolean): Promise<Response> {
  const baseOrigin = new URL(context.env.AUTH_BASE_URL).origin;
  if (!launch && context.req.header("origin") !== baseOrigin) {
    return context.json({ error: GENERIC_REJECTION }, 403);
  }
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return launch ? redirectToSignIn(context) : context.json({ error: GENERIC_REJECTION }, 401);
  let body: string | undefined;
  let origin: string;
  let destination: URL | null = null;
  if (launch) {
    const app = await getApplication(context.env, context.req.param("slug") ?? "");
    if (!app?.enabled || app.protocol !== "swa" || !app.binding || !app.launchUrl) return context.notFound();
    destination = URL.parse(app.launchUrl);
    if (!destination || destination.origin !== app.binding || destination.username || destination.password) return context.notFound();
    origin = app.binding;
  } else {
    try {
      body = await context.req.text();
      const value = JSON.parse(body) as { origin?: unknown } | null;
      origin = typeof value?.origin === "string" ? value.origin : "";
    } catch { return context.json({ error: GENERIC_REJECTION }, 400); }
  }
  // Only the exact registered origin of an enabled application may grant.
  const application = await getEnabledSwaApplicationByOrigin(context.env, origin);
  if (!application) {
    console.error("SWA grant rejected", { stage: "unregistered-origin" });
    return context.json({ error: GENERIC_REJECTION }, 401);
  }
  const policySubject = `swa:${application.origin}`;
  const check = await gateAppOpening(context.env, context.req.raw, session, policySubject, {
    required: launch, body, delivery: launch ? "navigate" : "json",
  });
  if (check) return check;
  const refuse = (reason: string, response: Response = context.json({ error: GENERIC_REJECTION }, 403)) => {
    recordAppActivity(context.env, { subject: policySubject, userId: session.user.id, kind: "authorization", method: "swa", reason });
    return response;
  };
  const binding = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
  if (binding) return refuse("session-location-changed", binding);
  // Deactivated accounts and sessions with an open step-up challenge get no grant.
  if (!(await issuanceAllowed(context.env, session))) {
    console.error("SWA grant rejected", { stage: "step-up-or-inactive" });
    return refuse("step-up-or-inactive");
  }
  // The per-application access policy gates grant issuance.
  // A factor the person enrolled themselves counts here as it does for every other kind of app.
  const holdsFactor = heldSecondFactors(await usableSecondFactors(context.env, session.user.id)).length > 0;
  if ((holdsFactor || userMustUseMfa(context.env, session.user as { role?: unknown })) && !(await sessionSatisfiesBaselineMfa(context.env, session, context.req.raw))) {
    console.error("SWA grant rejected", { stage: "mfa-required" });
    return refuse("mfa-required");
  }
  if (!(await externalOrganizationAllows(context.env, session.user.id, policySubject))) return refuse("external-organization-restricted");
  const location = await locationForApp(context.env, {
    request: context.req.raw, userId: session.user.id, path: context.req.path, subject: policySubject,
  });
  if (!location.allowed) return refuse("location-denied");
  const policy = await loadAppAccessPolicy(context.env, policySubject);
  if (policy) {
    // requireMfa honors session-bound proofs, not enrollment.
    if (!await sessionSatisfiesAppMfa(context.env, session, policySubject, policy, context.req.raw)) {
      console.error("SWA grant rejected", { stage: "mfa-required" });
      if (policy.mfaMethods?.length) return (await import("../security/step-up")).appMfaChallenge(context.env, session.user.id, policy.mfaMethods, session.session.token);
      return refuse("mfa-required");
    }
    const evaluation = await evaluateAppAccess(context.env, policy, session.user.id);
    if (!evaluation.allowed) {
      console.error("SWA grant rejected", { stage: "app-policy-denied" });
      return refuse("app-policy-denied");
    }
    // Prior-success bypass: a recent attestation for this origin/user skips
    // the fresh-grant friction by allowing the exchange flow directly.
    if (await hasRecentAppIssuance(context.env, policySubject, session.user.id, policy.bypassWindowSeconds)) {
      console.error("SWA grant bypassed by prior success", { stage: "prior-success-bypass" });
    }
  }
  const grantTtl = policy && policy.sessionTtlSeconds !== null
    ? policyTtlSeconds(policy, 5 * 60)
    : 5 * 60;
  const response = await auditStandaloneOperation(context.env, "swa.grant.issue", `${SWA_PREFIX}/grants`, async () => {
    const grant = await issueSwaGrant(context.env, {
      applicationId: application.id,
      userId: session.user.id,
      ttlSeconds: grantTtl,
    });
    if (policy) {
      await (await import("../access/policies")).recordAppIssuance(
        context.env,
        policySubject,
        session.user.id,
        "swa",
        policy.enforcementMode,
      );
    }
    if (destination) destination.hash = `wp_swa_grant=${encodeURIComponent(grant.nonce)}`;
    return {
      response: destination ? new Response(null, { status: 303, headers: { Location: destination.href, "Cache-Control": "no-store" } }) : Response.json(grant, { status: 201 }),
      actorUserId: session.user.id,
      targetUserId: application.id,
    };
  });
  if (response.ok || response.status === 303) {
    recordAppActivity(context.env, { subject: policySubject, userId: session.user.id, kind: "authorization", method: "swa" });
  }
  return response;
}

swaUserRoutes.get("/api/swa/launch/:slug", (context) => grantForApp(context, true));
swaUserRoutes.post("/api/swa/grants", (context) => grantForApp(context, false));

swaUserRoutes.post("/api/swa/exchange", async (context) => {
  const baseOrigin = new URL(context.env.AUTH_BASE_URL).origin;
  if (context.req.header("origin") !== baseOrigin) {
    return context.json({ error: GENERIC_REJECTION }, 403);
  }
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: GENERIC_REJECTION }, 401);
  const binding = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
  if (binding) return binding;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: GENERIC_REJECTION }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  const nonce = typeof value.nonce === "string" ? value.nonce : "";
  if (nonce.length === 0 || nonce.length > 128) return context.json({ error: GENERIC_REJECTION }, 400);
  const now = new Date().toISOString();
  const consumed = await context.env.DB.prepare(
    `UPDATE swa_grants SET consumed_at = ?
     WHERE nonce = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
     RETURNING application_id AS applicationId, expires_at AS expiresAt`,
  ).bind(now, nonce, session.user.id, now).first<{ applicationId: string; expiresAt: string }>();
  if (!consumed) {
    console.error("SWA exchange rejected", { stage: "invalid-or-replayed-nonce" });
    return context.json({ error: GENERIC_REJECTION }, 401);
  }
  // The attestation is the issuance; re-check in case the account or session
  // changed after the grant was handed out.
  if (!(await issuanceAllowed(context.env, session))) {
    console.error("SWA exchange rejected", { stage: "step-up-or-inactive" });
    return context.json({ error: GENERIC_REJECTION }, 403);
  }
  const application = await getSwaApplication(context.env, consumed.applicationId);
  if (!application || !application.enabled) {
    console.error("SWA exchange rejected", { stage: "application-unavailable" });
    return context.json({ error: GENERIC_REJECTION }, 401);
  }
  return auditStandaloneOperation(context.env, "swa.grant.exchange", `${SWA_PREFIX}/exchange`, async () => ({
    response: Response.json({
      attestation: {
        application: { id: application.id, name: application.name, origin: application.origin },
        userId: session.user.id,
        expiresAt: consumed.expiresAt,
      },
    }),
    actorUserId: session.user.id,
    targetUserId: application.id,
  }));
});
