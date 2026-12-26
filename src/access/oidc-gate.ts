import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import { edgeClientIp } from "../security/cidr";
import { oidcIssuer, type AuthInstance } from "../auth/config";
import { evaluateAppAccess, hasEnabledOidcApplication, loadAppAccessPolicy, type AppAccessPolicy } from "./policies";
import { sessionSatisfiesBaselineMfa } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa, workpassMfaRequired } from "../mfa/policy";
import { appMfaChallenge, sessionChallengeBlocks, usableSecondFactors } from "../security/step-up";
import { workpassClientId } from "../auth/workpass";
import { externalOrganizationAllows } from "../accounts/external-access";
import { loadRegisteredClient } from "../oauth/client-registry";
import { locationForApp } from "../security/location-gate";
import { askForOwedFactor } from "../security/owed-factor";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { fingerprintBlocksSignIn } from "../security/fingerprint";
import { browserOpening, consumeOpeningConsent, gateAppOpening, openingError, sessionSatisfiesAppMfa, type GrantMfaProof, type OpeningSession } from "./app-opening";
import { recordAppActivity } from "../applications/activity-store";

const claimScopes = new Map([
  ["email", "email"], ["email_verified", "email"],
  ["name", "profile"], ["given_name", "profile"], ["family_name", "profile"], ["middle_name", "profile"],
  ["nickname", "profile"], ["preferred_username", "profile"], ["profile", "profile"], ["picture", "profile"],
  ["website", "profile"], ["gender", "profile"], ["birthdate", "profile"], ["zoneinfo", "profile"],
  ["locale", "profile"], ["updated_at", "profile"],
  ["phone_number", "phone"], ["phone_number_verified", "phone"], ["groups", "groups"],
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const invalidRequest = () => Response.json({ error: "invalid_request" }, { status: 400 });

async function validateClaims(env: Env, clientId: string, params: URLSearchParams, bodyClaims: unknown): Promise<Response | null> {
  const signedOrQueryClaims = params.getAll("claims");
  if (signedOrQueryClaims.length > 1) return invalidRequest();
  const inputs: unknown[] = [...signedOrQueryClaims];
  if (bodyClaims !== undefined) inputs.push(bodyClaims);
  if (!inputs.length) return null;
  const requested = new Set<string>();
  for (const input of inputs) {
    let claims: unknown = input;
    if (typeof input === "string") {
      try { claims = JSON.parse(input); } catch { return invalidRequest(); }
    }
    if (!isObject(claims)) return invalidRequest();
    for (const section of [claims.userinfo, claims.id_token]) {
      if (section === undefined) continue;
      if (!isObject(section)) return invalidRequest();
      for (const claim of Object.keys(section)) requested.add(claim);
    }
  }
  const registeredScopes = new Set((await loadRegisteredClient(env, clientId))?.scopes ?? []);
  for (const claim of requested) {
    const scope = claimScopes.get(claim);
    if (claim === "address" || (scope !== undefined && !registeredScopes.has(scope))) {
      return Response.json({ error: "access_denied" }, { status: 403 });
    }
  }
  return null;
}

/** Check every external authorization continuation, not just the consent UI. */
export async function enforceOidcPolicy(request: Request, env: Env, auth: AuthInstance): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "");
  if (!["/api/auth/oauth2/authorize", "/api/auth/oauth2/consent", "/api/auth/oauth2/continue"].includes(path)) return null;
  try {
    const session = await auth.api.getSession({ headers: request.headers });
    if (!session && !(request.method === "GET" && url.searchParams.has("claims"))) return null;
    let params: URLSearchParams;
    let bodyClaims: unknown;
    if (request.method === "GET" && path === "/api/auth/oauth2/authorize") {
      params = url.searchParams;
    } else if (request.method === "POST") {
      const type = request.headers.get("content-type") ?? "";
      let query: unknown;
      if (type.includes("application/json")) {
        const body = await request.clone().json() as Record<string, unknown>;
        query = body?.oauth_query;
        bodyClaims = body?.claims;
      } else if (type.includes("application/x-www-form-urlencoded")) {
        const body = new URLSearchParams(await request.clone().text());
        if (body.getAll("oauth_query").length !== 1 || body.getAll("claims").length > 1) return invalidRequest();
        query = body.get("oauth_query");
        bodyClaims = body.get("claims") ?? undefined;
      }
      if (typeof query !== "string" || query.length > 16384 || !(await verifyOAuthQueryParams(query, env.AUTH_SECRET))) {
        return invalidRequest();
      }
      params = new URLSearchParams(query);
    } else {
      return null;
    }
    if (params.getAll("client_id").length !== 1 || !params.get("client_id")) return invalidRequest();
    const clientId = params.get("client_id")!;
    const claimsRejection = await validateClaims(env, clientId, params, bodyClaims);
    if (claimsRejection) return claimsRejection;
    if (!session) return null; // The provider handles authentication.
    const subject = `oidc:${clientId}`;
    const refusedBy = (reason: string) => recordAppActivity(env, { subject, userId: session.user.id,
      kind: "authorization", method: "oidc", reason });
    const prompt = params.get("prompt")?.split(" ").map((value) => value.trim()).filter(Boolean) ?? [];
    const passive = prompt.includes("none");
    const portal = clientId === await workpassClientId(env);
    if (portal ? path === "/api/auth/oauth2/authorize" && fingerprintBlocksSignIn(env) : await hasEnabledOidcApplication(env, clientId)) {
      if (request.method === "POST" && browserOpening(request) && request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
        return openingError("invalid_origin", 403);
      }
      const signature = params.get("sig");
      if (path === "/api/auth/oauth2/consent" && signature && browserOpening(request)) {
        await consumeOpeningConsent(env, request, session, subject, signature);
      }
      // The provider will send this request to sign-in. The resulting signed continuation opens the app.
      if (!portal && request.method === "GET" && params.getAll("prompt").length === 1 && prompt.length === 1 &&
          (prompt[0] === "login" || prompt[0] === "create")) return null;
      const check = await gateAppOpening(env, request, session, subject, { passive, delivery: "oauth" });
      if (check) return passive ? passiveAuthorizeAnswer(env, clientId, params, "interaction_required") : check;
    }
    const binding = await enforceAuthenticatedSessionGeoBinding(env, request, session);
    if (binding) {
      refusedBy("session-location-changed");
      return binding;
    }
    const location = env.AUTH_BASE_URL && await enforceLocationAtAuthorize(request, env, session, clientId, passive);
    if (location) {
      refusedBy("location-denied");
      if (!passive || request.method !== "GET") return location;
      const { error } = await location.json<{ error: string }>();
      return passiveAuthorizeAnswer(env, clientId, params, error);
    }
    const refused = await checkOidcAccess(env, clientId, session, { clientIp: edgeClientIp(request.headers), request });
    if (refused?.status === 403) {
      const detail = await refused.clone().json<{ reason?: string; requiredMethods?: unknown }>().catch(() => null);
      const reason = detail?.reason;
      refusedBy(reason === "mfa_required" || reason === "step_up_required" || reason === "external_organization_restricted" ||
        reason === "application_not_registered" ? reason : detail?.requiredMethods ? "mfa_required" : "app-policy-denied");
    }
    if (refused && passive && request.method === "GET") {
      const detail = await refused.clone().json<{ reason?: string; requiredMethods?: unknown }>().catch(() => null);
      const mfa = detail?.reason === "mfa_required" || detail?.reason === "step_up_required" || detail?.requiredMethods !== undefined;
      return passiveAuthorizeAnswer(env, clientId, params, mfa ? "interaction_required" : "access_denied");
    }
    if (refused?.status !== 403 || request.method !== "GET") return refused;
    const { reason } = await refused.clone().json<{ reason?: unknown }>();
    return (reason === "mfa_required" || reason === "step_up_required") && await askForOwedFactor(env, request, session) || refused;
  } catch (error) {
    reportRequestFailure(error, "oauth_policy_unavailable");
    return Response.json({ error: "Authorization policy unavailable" }, { status: 503 });
  }
}

/** Shared issuance policy; callers translate denials for their protocol. */
export async function checkOidcAccess(
  env: Env,
  clientId: string,
  session: { user: { id: string; role?: unknown }; session?: { token?: unknown } | null },
  /** `request`: the browser behind this; none where a device or a program redeems what was approved before. */
  options: { clientIp?: string | null; request?: Request | null; grantProof?: GrantMfaProof } = {},
): Promise<Response | null> {
  const sessionUser = session.user;
  const subject = `oidc:${clientId}`;
  const portal = clientId === await workpassClientId(env);
  if (!(await hasEnabledOidcApplication(env, clientId))) {
    return Response.json({ error: "access_denied", reason: "application_not_registered" }, { status: 403 });
  }
  if (!(await externalOrganizationAllows(env, sessionUser.id, subject))) {
    return Response.json({ error: "access_denied", reason: "external_organization_restricted" }, { status: 403 });
  }
  // A factor the person enrolled themselves is asked for at sign-in whatever
  // the policy (see loginRequiresSecondFactor), so a session that skipped it
  // must not be able to carry the password alone into an application.
  // Passkeys count for ordinary users. A privileged user who holds a second factor still owes it.
  const usable = await usableSecondFactors(env, sessionUser.id);
  const holdsFactor = heldSecondFactors(usable).length > 0;
  if (portal) {
    // WorkPass itself: a user who can complete a second factor must have done
    // so. One with no factor yet is let in to enroll.
    if (
      (holdsFactor || await workpassMfaRequired(env, sessionUser)) &&
      usable.length > 0 &&
      !(await sessionSatisfiesBaselineMfa(env, session, options.request ?? null))
    ) {
      return Response.json({ error: "access_denied", reason: "mfa_required" }, { status: 403 });
    }
  } else if ((holdsFactor || userMustUseMfa(env, sessionUser)) && !(await sessionSatisfiesBaselineMfa(env, session, options.request ?? null))) {
    return Response.json({ error: "access_denied", reason: "mfa_required" }, { status: 403 });
  }
  const sessionToken = session.session?.token;
  if (typeof sessionToken === "string" && sessionToken.length > 0 && await sessionChallengeBlocks(env, sessionToken)) {
    return Response.json({ error: "access_denied", reason: "step_up_required" }, { status: 403 });
  }
  const policy: AppAccessPolicy = (await loadAppAccessPolicy(env, subject)) ?? {
    subject, allowedMethods: "password,passkey", sessionTtlSeconds: null, bypassWindowSeconds: 0,
    enforcementMode: "enforce", requireMfa: false, groups: [], requiredAccount: null,
  };
  const mfa = portal ? { ...policy, mfaMaxAgeSeconds: null } : policy;
  if (!await sessionSatisfiesAppMfa(env, session, subject, mfa, options.request, options.grantProof)) {
    return policy.mfaMethods?.length ? appMfaChallenge(env, sessionUser.id, policy.mfaMethods, session.session?.token)
      : Response.json({ error: "access_denied", reason: "mfa_required" }, { status: 403 });
  }
  if (!(await evaluateAppAccess(env, policy, sessionUser.id, options)).allowed) {
    return Response.json({ error: "access_denied" }, { status: 403 });
  }
  return null;
}

/**
 * Starting an app sign-in from a place the policy does not allow. A browser
 * that could still prove its position is sent to the page that asks for it
 * and then back here; anything else ends at the access-denied page.
 */
async function enforceLocationAtAuthorize(request: Request, env: Env, session: { user: { id: string } }, clientId: string, passive: boolean): Promise<Response | null> {
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  const verdict = await locationForApp(env, { request, userId: session.user.id, path, subject: `oidc:${clientId}` });
  if (verdict.allowed) return null;
  if (passive || request.method !== "GET") {
    return Response.json({ error: passive && verdict.needsBrowser ? "interaction_required" : "access_denied", reason: "location_denied" }, { status: 403 });
  }
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const url = new URL(request.url);
  if (verdict.needsBrowser) {
    return Response.redirect(`${origin}/location?${new URLSearchParams({ redirect: `${url.pathname}${url.search}` })}`, 302);
  }
  return Response.redirect(`${origin}/api/auth/error?error=access_denied`, 302);
}

async function passiveAuthorizeAnswer(env: Env, clientId: string, params: URLSearchParams, error: string): Promise<Response> {
  const uri = params.get("redirect_uri");
  const client = await env.DB.prepare('SELECT redirectUris FROM "oauthClient" WHERE clientId = ? AND COALESCE(disabled, 0) = 0')
    .bind(clientId).first<{ redirectUris: string }>();
  const target = uri && URL.parse(uri);
  if (!target || !client || !(JSON.parse(client.redirectUris) as string[]).includes(uri!) || params.getAll("redirect_uri").length !== 1) {
    return Response.json({ error }, { status: 403 });
  }
  target.searchParams.set("error", error);
  const state = params.get("state");
  if (state !== null) target.searchParams.set("state", state);
  target.searchParams.set("iss", oidcIssuer(env));
  return new Response(null, { status: 302, headers: { Location: target.href, "Cache-Control": "no-store" } });
}

/**
 * All of the above for an authorization endpoint outside the provider's own:
 * the session's network, the app's rules with the second factor, the place and
 * the device. The callers translate the answer for their protocol.
 */
export async function enforceAppAuthorization(
  request: Request, env: Env, clientId: string, session: OpeningSession,
): Promise<Response | null> {
  try {
    const passive = new URL(request.url).searchParams.get("prompt") === "none";
    if (!(await hasEnabledOidcApplication(env, clientId))) {
      return Response.json({ error: "access_denied", reason: "application_not_registered" }, { status: 403 });
    }
    const screen = clientId === await workpassClientId(env) ? null : await gateAppOpening(env, request, session, `oidc:${clientId}`, { passive });
    return screen ?? await enforceAuthenticatedSessionGeoBinding(env, request, session)
      ?? await checkOidcAccess(env, clientId, session, { clientIp: edgeClientIp(request.headers), request })
      ?? await enforceLocationAtAuthorize(request, env, session, clientId, passive);
  } catch (error) {
    reportRequestFailure(error, "oauth_policy_unavailable");
    return Response.json({ error: "Authorization policy unavailable" }, { status: 503 });
  }
}
