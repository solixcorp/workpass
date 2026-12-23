import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import type { AuthInstance } from "../auth/config";
import { evaluateAppAccess, loadAppAccessPolicy } from "./policies";
import { sessionSatisfiesRequireMfa } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa, workpassMfaRequired } from "../mfa/policy";
import { appMfaChallenge, usableSecondFactors } from "../security/step-up";
import { workpassClientId } from "../auth/workpass";
import { externalOrganizationAllows } from "../accounts/external-access";

/** Check every external authorization continuation, not just the consent UI. */
export async function enforceOidcPolicy(request: Request, env: Env, auth: AuthInstance): Promise<Response | null> {
  const path = new URL(request.url).pathname;
  if (!["/api/auth/oauth2/authorize", "/api/auth/oauth2/consent", "/api/auth/oauth2/continue"].includes(path)) return null;
  try {
    const session = await auth.api.getSession({ headers: request.headers });
    if (!session) return null; // The provider requires authentication itself.
    let params: URLSearchParams;
    if (request.method === "GET" && path === "/api/auth/oauth2/authorize") {
      params = new URL(request.url).searchParams;
    } else if (request.method === "POST") {
      const type = request.headers.get("content-type") ?? "";
      let query: unknown;
      if (type.includes("application/json")) {
        const body = await request.clone().json() as Record<string, unknown>;
        query = body?.oauth_query;
      } else if (type.includes("application/x-www-form-urlencoded")) {
        const body = new URLSearchParams(await request.clone().text());
        if (body.getAll("oauth_query").length !== 1) return Response.json({ error: "invalid_request" }, { status: 400 });
        query = body.get("oauth_query");
      }
      if (typeof query !== "string" || query.length > 16384 || !(await verifyOAuthQueryParams(query, env.AUTH_SECRET))) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }
      params = new URLSearchParams(query);
    } else {
      return null;
    }
    if (params.getAll("client_id").length !== 1 || !params.get("client_id")) return Response.json({ error: "invalid_request" }, { status: 400 });
    const clientId = params.get("client_id")!;
    return await checkOidcAccess(env, clientId, session);
  } catch (error) {
    reportRequestFailure(error, "oauth_policy_unavailable");
    return Response.json({ error: "Authorization policy unavailable" }, { status: 503 });
  }
}

/** Shared issuance policy; callers translate denials for their protocol. */
export async function checkOidcAccess(env: Env, clientId: string, session: { user: { id: string; role?: unknown }; session?: { token?: unknown } | null }): Promise<Response | null> {
    const sessionUser = session.user as { id: string; role?: unknown };
    // A client with no application behind it is not part of the registry:
    // nothing may be issued for it, whatever the OAuth provider still has on file.
    const registered = await env.DB.prepare(
      "SELECT 1 AS ok FROM applications WHERE protocol = 'oidc' AND binding = ? LIMIT 1",
    ).bind(clientId).first<{ ok: number }>();
    if (!registered) return Response.json({ error: "access_denied", reason: "application_not_registered" }, { status: 403 });
    if (!(await externalOrganizationAllows(env, sessionUser.id, `oidc:${clientId}`))) {
      return Response.json({ error: "access_denied", reason: "external_organization_restricted" }, { status: 403 });
    }
    // A factor the person enrolled themselves is asked for at sign-in whatever
    // the policy (see loginRequiresSecondFactor), so a session that skipped it
    // must not be able to carry the password alone into an application.
    // Any recorded proof counts, a passkey sign-in included.
    const usable = await usableSecondFactors(env, sessionUser.id);
    const holdsFactor = heldSecondFactors(usable).length > 0;
    if (clientId === (await workpassClientId(env))) {
      // WorkPass itself: a user who can complete a second factor must have done
      // so. One with no factor yet is let in to enroll.
      if (
        (holdsFactor || await workpassMfaRequired(env, sessionUser)) &&
        usable.length > 0 &&
        !(await sessionSatisfiesRequireMfa(env, session))
      ) {
        return Response.json({ error: "access_denied", reason: "mfa_required" }, { status: 403 });
      }
    } else if ((holdsFactor || userMustUseMfa(env, sessionUser)) && !(await sessionSatisfiesRequireMfa(env, session))) {
      return Response.json({ error: "access_denied", reason: "mfa_required" }, { status: 403 });
    }
    const policy = await loadAppAccessPolicy(env, `oidc:${clientId}`);
    if (policy) {
      if (policy.requireMfa && !(await sessionSatisfiesRequireMfa(env, session, policy.mfaMethods))) {
        return policy.mfaMethods?.length ? appMfaChallenge(env, session.user.id, policy.mfaMethods, session.session?.token) : Response.json({ error: "access_denied" }, { status: 403 });
      }
      if (!(await evaluateAppAccess(env, policy, session.user.id)).allowed) {
        return Response.json({ error: "access_denied" }, { status: 403 });
      }
    }
  return null;
}
