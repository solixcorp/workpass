/**
 * WS-Federation administration and protocol routes. The administration
 * lifecycle mirrors the SAML provider lifecycle (disabled creation, deliberate
 * enablement, two-step retirement); the protocol side implements only the
 * narrowly documented passive sign-in profile in docs/design/wsfed-profile.md.
 */

import { Hono } from "hono";
import { locationForApp } from "../security/location-gate";
import type { Context } from "hono";
import { requireAdministrator } from "../security/authorization";
import { createAuth } from "../auth/config";
import { gateAppOpening, sessionSatisfiesAppMfa } from "../access/app-opening";
import type { Env } from "../env";
import { externalOrganizationAllows } from "../accounts/external-access";
import { auditStandaloneOperation } from "../audit/store";
import {
  createWsfedRelyingParty,
  getEnabledWsfedRelyingPartyByRealm,
  getWsfedRelyingParty,
  setWsfedRelyingPartyEnabled,
  validateWsfedRelyingParty,
} from "./relying-parties";
import { buildWsfedSignInResult } from "./token";
import { redirectToSignIn } from "../pages/sso-login";
import { sessionSatisfiesBaselineMfa } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa } from "../mfa/policy";
import { usableSecondFactors } from "../security/step-up";
import { requestClientIp } from "../security/rate-budget";
import { loadSamlIdpSigningMaterial } from "../saml/protocol-routes";
import { postPageCsp } from "../saml/post-page";
import { issuanceAllowed } from "../security/issuance-guard";
import { askForOwedFactor } from "../security/owed-factor";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { digestVisitorId } from "../security/fingerprint";
import { constantTimeTokenMatches } from "../security/tokens";
import { claimNamespace, samlAttributeRelease } from "../claims/protocol-claims";
import { assertionFields, disclose } from "../applications/disclosures";
import { recordAppActivity } from "../applications/activity-store";
import {
  evaluateAppAccess,
  loadAppAccessPolicy,
  policyTtlSeconds,
  recordAppIssuance,
  type AppAccessPolicy,
} from "../access/policies";

export const WSFED_SIGNIN_PATH = "/wsfed/signin";
export const WSFED_METADATA_PATH = "/wsfed/metadata";
export const WSFED_SIGNOUT_PATH = "/wsfed/signout";

const GENERIC_REJECTION = "The single sign-on request cannot be processed";
const UNAVAILABLE = "WS-Federation single sign-on is not available";
const MAX_CTX_BYTES = 256;
const WA_SIGNIN = "wsignin1.0";
const WA_SIGNOUT = "wsignout1.0";
const WA_SIGNOUT_CLEANUP = "wsignoutcleanup1.0";

function defaultEmptyPolicy(subject: string): AppAccessPolicy {
  return {
    subject,
    allowedMethods: "password,passkey",
    sessionTtlSeconds: null,
    bypassWindowSeconds: 28800,
    enforcementMode: "enforce",
    requireMfa: false,
    mfaMethods: [],
    groups: [],
    requiredAccount: null,
  };
}

export const wsfedAdminRoutes = new Hono<{ Bindings: Env }>();

wsfedAdminRoutes.get("/wsfed-relying-parties", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const result = await context.env.DB.prepare(
    "SELECT id, realm, reply_url AS replyUrl, enabled FROM wsfed_relying_parties ORDER BY id ASC LIMIT 200",
  ).all<{ id: string; realm: string; replyUrl: string; enabled: number }>();
  return context.json({
    parties: result.results.map((row) => ({ ...row, enabled: row.enabled === 1 })),
  });
});

wsfedAdminRoutes.post("/wsfed-relying-parties", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON body" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return context.json({ error: "Invalid body" }, 400);
  const value = body as Record<string, unknown>;
  if (typeof value.realm !== "string" || typeof value.replyUrl !== "string") {
    return context.json({ error: "realm and replyUrl are required" }, 400);
  }
  const party = { id: crypto.randomUUID(), realm: value.realm, replyUrl: value.replyUrl };
  try { validateWsfedRelyingParty({ ...party, enabled: false }); } catch { return context.json({ error: "Invalid relying party" }, 400); }
  return auditStandaloneOperation(context.env, "wsfed.relying_party.create", "/api/admin/wsfed-relying-parties", async () => {
    const inserted = await createWsfedRelyingParty(context.env, { ...party, createdBy: actor.userId });
    return {
      response: inserted
        ? Response.json({ party: { ...party, enabled: false } }, { status: 201 })
        : Response.json({ error: "A relying party with this realm already exists" }, { status: 409 }),
      actorUserId: actor.userId,
    };
  });
});

wsfedAdminRoutes.post("/wsfed-relying-parties/:id/enable", async (context) => {
  return withRelyingParty(context, "wsfed.relying_party.enable", true);
});

wsfedAdminRoutes.post("/wsfed-relying-parties/:id/disable", async (context) => {
  return withRelyingParty(context, "wsfed.relying_party.disable", false);
});

async function withRelyingParty(
  context: Context<{ Bindings: Env }>,
  eventType: string,
  enabled: boolean,
): Promise<Response> {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid relying party" }, 400);
  const party = await getWsfedRelyingParty(context.env, id);
  if (!party) return context.json({ error: "Relying party not found" }, 404);
  return auditStandaloneOperation(context.env, eventType, context.req.path, async () => {
    const changed = await setWsfedRelyingPartyEnabled(context.env, id, enabled);
    return {
      response: changed
        ? Response.json({ party: { id: party.id, realm: party.realm, replyUrl: party.replyUrl, enabled } })
        : Response.json({ error: "Relying party not found" }, { status: 404 }),
      actorUserId: actor.userId,
      targetUserId: id,
    };
  });
}

wsfedAdminRoutes.delete("/wsfed-relying-parties/:id", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid relying party" }, 400);
  return auditStandaloneOperation(context.env, "wsfed.relying_party.delete", context.req.path, async () => {
    const party = await getWsfedRelyingParty(context.env, id);
    if (!party) return { response: Response.json({ error: "Relying party not found" }, { status: 404 }), actorUserId: actor.userId };
    if (party.enabled) {
      return { response: Response.json({ error: "Disable the relying party before deleting it" }, { status: 409 }), actorUserId: actor.userId, targetUserId: id };
    }
    const removed = await context.env.DB.prepare(
      "DELETE FROM wsfed_relying_parties WHERE id = ? AND enabled = 0",
    ).bind(id).run();
    return {
      response: removed.meta.changes === 1
        ? Response.json({ deleted: true })
        : Response.json({ error: "Relying party not found" }, { status: 404 }),
      actorUserId: actor.userId,
      targetUserId: id,
      eventContext: { targetName: party.realm },
    };
  });
});

export const wsfedProtocolRoutes = new Hono<{ Bindings: Env }>();

wsfedProtocolRoutes.get(WSFED_SIGNIN_PATH, async (context) => {
  const now = new Date();
  try {
    // Stage 0: the shared IdP signing pair must be ready.
    const signing = await loadSamlIdpSigningMaterial(context.env);
    if (!signing) {
      console.error("WS-Fed sign-in rejected: signing material is not configured");
      return context.json({ error: UNAVAILABLE }, 503);
    }
    const query = new URL(context.req.url).searchParams;
    const wa = query.get("wa");
    if (wa === WA_SIGNOUT || wa === WA_SIGNOUT_CLEANUP) {
      // A GET can be fired by any site (an <img> is enough), so it only asks;
      // the session ends on the same-origin POST below, as with the OIDC
      // RP-initiated logout confirmation.
      const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
      if (!session) return signOutPage(SIGNED_OUT_BODY);
      const csrf = await signOutToken(context.env, session.session.token);
      return signOutPage([
        "<h1>로그아웃할까요?</h1>",
        "<p>앱에서 WorkPass 로그아웃을 요청했어요. 로그아웃하려면 아래 버튼을 누르세요.</p>",
        `<form method="post" action="${WSFED_SIGNOUT_PATH}">`,
        `<input type="hidden" name="csrf" value="${csrf}"/>`,
        '<button type="submit">로그아웃</button>',
        "</form>",
      ].join(""));
    }
    if (wa !== WA_SIGNIN) return rejectSignin(context, "unrecognized-wa");

    // Stage 1: select the enabled relying party from the untrusted realm.
    const realm = query.get("wtrealm") ?? "";
    const party = await getEnabledWsfedRelyingPartyByRealm(context.env, realm);
    if (!party) {
      console.error("WS-Fed sign-in rejected: realm is not an enabled registration", { stage: "unregistered-realm" });
      return context.json({ error: GENERIC_REJECTION }, 401);
    }

    // Stage 2: the reply URL must match the registered reply exactly.
    const reply = query.get("wreply");
    if (reply !== null && reply !== party.replyUrl) return rejectSignin(context, "reply-mismatch");

    // Stage 3: a mandatory session; passive sign-in carries no signed request.
    const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
    if (!session) return redirectToSignIn(context);
    const policySubject = `wsfed:${party.realm}`;
    const check = await gateAppOpening(context.env, context.req.raw, session, policySubject);
    if (check) return check;
    const denied = (reason: string, response: Response = rejectSignin(context, reason)) => {
      recordAppActivity(context.env, { userId: session.user.id, subject: policySubject, kind: "issuance", method: "wsfed", reason });
      return response;
    };
    // A deactivated account or an open step-up challenge withholds the token,
    // the same answer as an unmet MFA requirement.
    const askFactor = () => askForOwedFactor(context.env, context.req.raw, session);
    if (!(await issuanceAllowed(context.env, session))) return await askFactor() ?? denied("step-up-or-inactive");
    const geoViolation = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
    if (geoViolation) return denied("session-location-changed", geoViolation);
    const email = session.user.email;
    if (!email || email.length > 256) return denied("no-nameid");
    // Self-enrolled second factors and global MFA requirements apply identically to OIDC/SAML.
    const sessionUser = session.user as { id: string; role?: unknown };
    const usable = await usableSecondFactors(context.env, sessionUser.id);
    const holdsFactor = heldSecondFactors(usable).length > 0;
    if ((holdsFactor || userMustUseMfa(context.env, sessionUser)) && !(await sessionSatisfiesBaselineMfa(context.env, session, context.req.raw))) {
      return await askFactor() ?? denied("mfa-required");
    }
    if (!(await externalOrganizationAllows(context.env, session.user.id, policySubject))) {
      return denied("external-organization-restricted");
    }
    const location = await locationForApp(context.env, { request: context.req.raw, userId: session.user.id, path: context.req.path, subject: policySubject });
    if (!location.allowed) return denied("location-denied", context.redirect(`${new URL(context.env.AUTH_BASE_URL).origin}/api/auth/error?error=access_denied`, 302));
    const policy = await loadAppAccessPolicy(context.env, policySubject);
    if (policy?.requireMfa) {
      const satisfied = await sessionSatisfiesAppMfa(context.env, session, policySubject, policy, context.req.raw);
      if (!satisfied) {
        if (policy.mfaMethods?.length) return (await import("../security/step-up")).appMfaChallenge(context.env, session.user.id, policy.mfaMethods, session.session.token);
        return denied("mfa-required");
      }
    }
    const evaluation = await evaluateAppAccess(
      context.env,
      policy ?? defaultEmptyPolicy(policySubject),
      session.user.id,
      { clientIp: requestClientIp(context.req.raw) },
    );
    if (!evaluation.allowed) return denied("app-policy-denied");

    const authenticatedAt = new Date(session.session?.createdAt);
    if (!Number.isFinite(authenticatedAt.getTime()) || authenticatedAt.getTime() > now.getTime() + 2 * 60_000) {
      return denied("invalid-session-time");
    }

    // Stage 4: issue and deliver the signed token via POST binding.
    const wctx = query.get("wctx") ?? null;
    if (wctx !== null && new TextEncoder().encode(wctx).length > MAX_CTX_BYTES) {
      return denied("oversized-context");
    }
    // Attribute release fails closed on the operator flags; disabled flags
    // yield no AttributeStatement.
    const releasedAttributes = await samlAttributeRelease(
      context.env,
      wsfedSessionToken(session),
      sessionUserId(session),
      session.user.id,
      policySubject,
    );
    const issued = await buildWsfedSignInResult({
      wctx,
      realm: party.realm,
      replyUrl: party.replyUrl,
      identity: { nameId: email },
      signing,
      now,
      lifetimeSeconds: policy ? policyTtlSeconds(policy, 5 * 60) : undefined,
      attributeRelease: releasedAttributes.length > 0
        ? { namespace: claimNamespace(context.env), attributes: releasedAttributes }
        : undefined,
    });
    await recordAppIssuance(
      context.env,
      policySubject,
      session.user.id,
      "wsfed",
      policy?.enforcementMode ?? "enforce",
    );
    const replyOrigin = new URL(party.replyUrl).origin;
    const response = await auditStandaloneOperation(context.env, "wsfed.token.issue", WSFED_SIGNIN_PATH, async () => ({
      response: new Response(issued.postPage, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
          "Content-Security-Policy": postPageCsp(issued.scriptNonce, replyOrigin),
        },
      }),
      actorUserId: session.user.id,
      targetUserId: party.id,
    }));
    if (response.ok) {
      const namespace = claimNamespace(context.env);
      disclose(context.env, policySubject, session.user.id, "wsfed", assertionFields(email,
        releasedAttributes.map(({ name, value }) => ({ name: `${namespace}/${name}`, value })), "NameIdentifier"));
      recordAppActivity(context.env, { userId: session.user.id, subject: policySubject, kind: "issuance", method: "wsfed" });
    }
    return response;
  } catch (error) {
    console.error("WS-Fed sign-in rejected: unexpected failure", {
      name: error instanceof Error ? error.name : "UnknownError",
    });
    return context.json({ error: GENERIC_REJECTION }, 500);
  }
});

wsfedProtocolRoutes.post(WSFED_SIGNOUT_PATH, async (context) => {
  // Browsers send Origin on a form POST; a cross-site form cannot forge it.
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) {
    return context.json({ error: GENERIC_REJECTION }, 403);
  }
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return signOutPage(SIGNED_OUT_BODY);
  const form = await context.req.parseBody().catch(() => ({} as Record<string, unknown>));
  const provided = typeof form.csrf === "string" ? form.csrf : "";
  const expected = await signOutToken(context.env, session.session.token);
  if (!provided || !constantTimeTokenMatches(provided, expected)) {
    return context.json({ error: GENERIC_REJECTION }, 403);
  }
  return auditStandaloneOperation(context.env, "wsfed.signout", WSFED_SIGNOUT_PATH, async () => {
    const ended = await auth.api.signOut({ headers: context.req.raw.headers, asResponse: true });
    const response = signOutPage(SIGNED_OUT_BODY);
    // Better Auth's own answer carries the cookie-clearing headers.
    for (const cookie of ended.headers.getSetCookie()) response.headers.append("Set-Cookie", cookie);
    return { response, actorUserId: session.user.id, targetUserId: session.user.id };
  });
});

const SIGNED_OUT_BODY = "<h1>로그아웃했어요</h1><p>이 브라우저에서 WorkPass 로그아웃을 마쳤어요.</p>";

/** Bound to the session it confirms, so a token from another browser is useless. */
function signOutToken(env: Env, sessionToken: string): Promise<string> {
  return digestVisitorId(env, `wsfed-signout:${sessionToken}`);
}

function signOutPage(body: string): Response {
  return new Response(
    `<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"/><title>WorkPass 로그아웃</title></head><body>${body}</body></html>`,
    {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      },
    },
  );
}

function rejectSignin(context: Context<{ Bindings: Env }>, stage: string, status: 400 | 401 = 400) {
  console.error("WS-Fed sign-in rejected", { stage });
  return context.json({ error: GENERIC_REJECTION }, status);
}

/** Federation metadata for reliance by legacy applications. */
wsfedProtocolRoutes.get(WSFED_METADATA_PATH, async (context) => {
  const signing = await loadSamlIdpSigningMaterial(context.env);
  if (!signing) return context.json({ error: UNAVAILABLE }, 503);
  context.header("Cache-Control", "no-store");
  context.header("Content-Type", "application/xml; charset=utf-8");
  return context.body(buildFederationMetadata(context.env, signing), 200);
});

function buildFederationMetadata(env: Env, signing: NonNullable<Awaited<ReturnType<typeof loadSamlIdpSigningMaterial>>>): string {
  const certificateBase64 = pemCertificateBody(signing.certificate);
  const previousBase64 = signing.previousCertificate ? pemCertificateBody(signing.previousCertificate) : null;
  const baseUrl = new URL(env.AUTH_BASE_URL);
  const metadataEntity = `${baseUrl.origin}${WSFED_METADATA_PATH}`;
  return [
    '<?xml version="1.0" encoding="utf-8"?>',
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${metadataEntity}">`,
    '<md:IDPSSODescriptor protocolSupportEnumeration="http://schemas.xmlsoap.org/ws/2005/02/trust/13">',
    '<md:KeyDescriptor use="signing">',
    '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
    '<ds:X509Data><ds:X509Certificate>' + certificateBase64 + '</ds:X509Certificate></ds:X509Data>',
    '</ds:KeyInfo>',
    '</md:KeyDescriptor>',
    ...(previousBase64
      ? ['<md:KeyDescriptor use="signing">',
         '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
         '<ds:X509Data><ds:X509Certificate>' + previousBase64 + '</ds:X509Certificate></ds:X509Data>',
         '</ds:KeyInfo>',
         '</md:KeyDescriptor>']
      : []),
    '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>',
    '<md:PassiveRequestorEndpoint>',
    `<wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>${baseUrl.origin}${WSFED_SIGNIN_PATH}</wsa:Address></wsa:EndpointReference>`,
    '</md:PassiveRequestorEndpoint>',
    '</md:IDPSSODescriptor>',
    '</md:EntityDescriptor>',
  ].join("");
}

function pemCertificateBody(certificatePem: string): string {
  const header = certificatePem.indexOf("-----BEGIN CERTIFICATE-----");
  const footer = certificatePem.lastIndexOf("-----END CERTIFICATE-----");
  if (header < 0 || footer < 0 || footer < header) throw new Error("certificate is not PEM");
  return certificatePem.slice(header + "-----BEGIN CERTIFICATE-----".length, footer).replace(/\s+/g, "");
}

type WsfedSession = Awaited<ReturnType<ReturnType<typeof createAuth>["api"]["getSession"]>>;

/** The Better Auth session id (`sid` used to resolve the active account). */
function sessionUserId(session: NonNullable<WsfedSession>): string | null {
  const inner = (session as { session?: { id?: unknown } }).session;
  return typeof inner?.id === "string" && inner.id.length > 0 ? inner.id : null;
}

/** The switch context is keyed by the raw session token. */
function wsfedSessionToken(session: NonNullable<WsfedSession>): string | null {
  const inner = (session as { session?: { token?: unknown } }).session;
  return typeof inner?.token === "string" && inner.token.length > 0 ? inner.token : null;
}
