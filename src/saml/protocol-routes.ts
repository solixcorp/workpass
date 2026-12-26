/**
 * SAML SSO protocol routes:
 * - GET /saml/sso (HTTP-Redirect binding; signed required unless SP explicitly opts out)
 * - POST /saml/sso (HTTP-POST binding; allowed only when SP explicitly opts out of signed requests)
 * - GET /saml/login/:slug (IdP-Initiated SSO for an enabled SAML application)
 * - GET /saml/metadata (Public IdP metadata)
 * - GET /saml/slo and POST /saml/slo (SP-initiated logout)
 */

import { Hono } from "hono";
import { browserOpening, gateAppOpening, holdSamlSignIn, sessionSatisfiesAppMfa } from "../access/app-opening";
import { locationForApp } from "../security/location-gate";
import type { Context } from "hono";
import type { Env } from "../env";
import { externalOrganizationAllows } from "../accounts/external-access";
import { createAuth } from "../auth/config";
import { appSessionSnapshot, logoutUserFromApps } from "../oauth/app-logout";
import { auditStandaloneOperation } from "../audit/store";
import { executeInlineHooks } from "../hooks/inline-hooks";
import { verifySamlRedirectSignature } from "./redirect-signature";
import {
  decodePostSamlMessage,
  escapeSamlXml,
  inflateSamlMessage,
  parseSamlAuthnRequest,
  type ParsedSamlAuthnRequest,
} from "./request-binding";
import { claimVerifiedSamlRequest } from "./request-claims";
import {
  evaluateAppAccess,
  loadAppAccessPolicy,
  recordAppIssuance,
  policyTtlSeconds,
  type AppAccessPolicy,
} from "../access/policies";
import { sessionSatisfiesBaselineMfa } from "../mfa/second-factor";
import { heldSecondFactors, userMustUseMfa } from "../mfa/policy";
import { usableSecondFactors } from "../security/step-up";
import { requestClientIp } from "../security/rate-budget";
import { getEnabledSamlServiceProviderByEntityId, NAME_ID_FORMATS, type SamlServiceProvider } from "./service-providers";
import { importSamlIdpPrivateKey, importSamlServiceProviderTrustedKey } from "./certificates";
import { buildSignedLogoutResponse, buildSignedSamlResponse, type IssuedSamlResponse, type SamlResponseParams, type SamlSigningMaterial } from "./assertion";
import { buildEncryptedSamlResponseXml } from "./encryption";
import { recordSamlSpSession } from "./idp-slo";
import { loadSamlEncryptionSettings } from "./routes";
import { issueSamlSessionIndex, matchesSamlSession, parseSamlLogoutRequest } from "./slo";
import { sessionAbsoluteDeadline } from "../auth/login-session";
import { buildSamlIdpMetadata } from "./metadata";
import { samlAttributeRelease } from "../claims/protocol-claims";
import { mappedSamlAttributes, nameFormatFor } from "./attribute-mapping";
import { cachedProtocolDocument, storeProtocolDocument } from "../web/protocol-cache";
import { redirectToSignIn } from "../pages/sso-login";
import { issuanceAllowed } from "../security/issuance-guard";
import { askForOwedFactor } from "../security/owed-factor";
import { enforceAuthenticatedSessionGeoBinding, revokeBoundSession } from "../security/session-geo-binding";
import { autoSubmitScript, postPageCsp, postPageNonce } from "./post-page";
import { assertionFields, disclose } from "../applications/disclosures";
import { recordAppActivity } from "../applications/activity-store";

export const SAML_SSO_PATH = "/saml/sso";
const SAML_SLO_PATH = "/saml/slo";
export const SAML_LOGIN_PATH = "/saml/login/:slug";

/** Maximum age of an AuthnRequest IssueInstant once clock skew is allowed. */
const ISSUE_INSTANT_MAX_AGE_MS = 5 * 60_000;
/** Allowed clock skew between us and the SP. */
const ISSUE_INSTANT_SKEW_MS = 2 * 60_000;
const MAX_POST_BODY_LENGTH = 96_000;
const MAX_RELAY_STATE_BYTES = 80;

const GENERIC_REJECTION = "The authentication request cannot be processed";
const UNAVAILABLE = "SAML single sign-on is not available";

export const samlProtocolRoutes = new Hono<{ Bindings: Env }>();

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

/**
 * Extract raw HTTP-Redirect query parameters strictly (rejecting duplicate or
 * percent-encoded SAML parameter names and SAMLResponse).
 */
function parseStrictRedirectParams(requestUrl: string): Map<string, string> | null {
  const url = new URL(requestUrl);
  const pieces = url.search.slice(1).split("&");
  const entries = new Map<string, string>();
  for (const piece of pieces) {
    if (!piece) continue;
    const separator = piece.indexOf("=");
    if (separator < 0) return null;
    const rawName = piece.slice(0, separator);
    const rawValue = piece.slice(separator + 1);
    let name: string;
    let value: string;
    try {
      name = decodeURIComponent(rawName.replace(/\+/g, " "));
      value = decodeURIComponent(rawValue.replace(/\+/g, " "));
    } catch {
      return null;
    }
    if (["SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature"].includes(name)) {
      if (rawName !== name || entries.has(name)) return null;
      entries.set(name, value);
    }
  }
  if (entries.has("SAMLResponse")) return null;
  const relay = entries.get("RelayState");
  if (relay !== undefined && new TextEncoder().encode(relay).length > MAX_RELAY_STATE_BYTES) {
    return null;
  }
  return entries;
}

function isFreshIssueInstant(issueInstant: Date, now: Date): boolean {
  return (
    now.getTime() - issueInstant.getTime() <= ISSUE_INSTANT_MAX_AGE_MS + ISSUE_INSTANT_SKEW_MS &&
    issueInstant.getTime() - now.getTime() <= ISSUE_INSTANT_SKEW_MS
  );
}

async function postParams(context: Context<{ Bindings: Env }>) {
  const type = context.req.header("content-type")?.split(";")[0].trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") return null;
  const raw = await context.req.text();
  if (!raw || raw.length > MAX_POST_BODY_LENGTH) return null;
  const params = new URLSearchParams(raw);
  if (params.getAll("SAMLRequest").length !== 1 || params.has("SAMLResponse") ||
      params.getAll("RelayState").length > 1 || params.has("Signature") || params.has("SigAlg") ||
      new TextEncoder().encode(params.get("RelayState") ?? "").length > MAX_RELAY_STATE_BYTES) return null;
  return params;
}

function claimRequest(env: Env, providerId: string, request: { id: string; issueInstant: Date }) {
  return claimVerifiedSamlRequest({
    env, providerId, requestId: request.id,
    expiresAt: new Date(request.issueInstant.getTime() + ISSUE_INSTANT_MAX_AGE_MS + ISSUE_INSTANT_SKEW_MS + 1000),
  });
}

function postResponse(issued: IssuedSamlResponse, destination: string) {
  return new Response(issued.postPage, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": postPageCsp(issued.scriptNonce, new URL(destination).origin),
    },
  });
}

async function buildEncryptedSamlPost(params: SamlResponseParams, certificate: string): Promise<IssuedSamlResponse> {
  const xml = await buildEncryptedSamlResponseXml(params, certificate);
  let binary = "";
  for (const byte of new TextEncoder().encode(xml)) binary += String.fromCharCode(byte);
  const samlResponse = btoa(binary);
  const scriptNonce = postPageNonce();
  const relay = params.relayState === null ? ""
    : `<input type="hidden" name="RelayState" value="${escapeSamlXml(params.relayState)}"/>`;
  const postPage = [
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/><title>Continue to your application</title></head><body>',
    `<form method="post" action="${escapeSamlXml(params.acsUrl)}">`,
    `<input type="hidden" name="SAMLResponse" value="${samlResponse}"/>`,
    relay,
    '<noscript><button type="submit">Continue</button></noscript></form>',
    autoSubmitScript(scriptNonce),
    "</body></html>",
  ].join("");
  return { samlResponse, postPage, scriptNonce };
}

async function authorizeAndIssueSamlResponse(options: {
  context: Context<{ Bindings: Env }>;
  provider: SamlServiceProvider;
  signing: SamlSigningMaterial;
  now: Date;
  auditPath: string;
  request: ParsedSamlAuthnRequest | null;
  relayState: string | null;
}): Promise<Response> {
  const { context, provider, signing, now, auditPath, request, relayState } = options;
  const allowedAcsUrls = provider.acsUrls?.length ? provider.acsUrls : [provider.acsUrl];
  const targetAcsUrl = request?.acsUrl ?? provider.acsUrl;
  if (!allowedAcsUrls.includes(targetAcsUrl)) return reject(context, "acs-mismatch");

  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  const policySubject = `saml:${provider.entityId}`;
  if (!session) {
    if (request?.isPassive) return reject(context, "passive-session-unavailable");
    if (browserOpening(context.req.raw) && (context.req.method === "POST" || context.req.url.length > 2000)) {
      return holdSamlSignIn(context.env, context.req.raw, policySubject, context.req.method === "POST" ? await context.req.text() : null);
    }
    return redirectToSignIn(context);
  }

  const check = await gateAppOpening(context.env, context.req.raw, session, policySubject, {
    passive: request?.isPassive,
    ...(context.req.method === "POST" ? { body: await context.req.text() } : {}),
  });
  if (check) return check;
  const denied = (reason: string, response: Response = reject(context, reason)) => {
    recordAppActivity(context.env, { userId: session.user.id, subject: policySubject, kind: "issuance", method: "saml", reason });
    return response;
  };

  const askFactor = async () => request?.isPassive ? null : askForOwedFactor(context.env, context.req.raw, session);
  if (!(await issuanceAllowed(context.env, session))) return await askFactor() ?? denied("step-up-or-inactive");
  const geoViolation = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
  if (geoViolation) return denied("session-location-changed", geoViolation);

  const sessionUser = session.user as { id: string; role?: unknown };
  const usable = await usableSecondFactors(context.env, sessionUser.id);
  const holdsFactor = heldSecondFactors(usable).length > 0;
  if ((holdsFactor || userMustUseMfa(context.env, sessionUser)) && !(await sessionSatisfiesBaselineMfa(context.env, session, context.req.raw))) {
    return await askFactor() ?? denied("mfa-required");
  }

  if (!(await externalOrganizationAllows(context.env, session.user.id, policySubject))) {
    return denied("external-organization-restricted");
  }
  const location = await locationForApp(context.env, {
    request: context.req.raw,
    userId: session.user.id,
    path: context.req.path,
    subject: policySubject,
  });
  if (!location.allowed) {
    if (request?.isPassive) return denied("location-denied", reject(context, "location-denied", 403));
    return denied("location-denied", context.redirect(`${new URL(context.env.AUTH_BASE_URL).origin}/api/auth/error?error=access_denied`, 302));
  }

  const policy = await loadAppAccessPolicy(context.env, policySubject);
  if (policy?.requireMfa) {
    const satisfied = await sessionSatisfiesAppMfa(context.env, session, policySubject, policy, context.req.raw);
    if (!satisfied) {
      if (request?.isPassive) return denied("mfa-required", reject(context, "mfa-required", 403));
      if (policy.mfaMethods?.length) {
        return (await import("../security/step-up")).appMfaChallenge(context.env, session.user.id, policy.mfaMethods, session.session.token);
      }
      return denied("mfa-required");
    }
  }
  const evaluation = await evaluateAppAccess(
    context.env,
    policy ?? defaultEmptyPolicy(policySubject),
    session.user.id,
    { clientIp: requestClientIp(context.req.raw) },
  );
  if (!evaluation.allowed) {
    return denied("app-policy-denied");
  }

  const nameIdFormat = provider.nameIdFormat ?? "emailAddress";
  const nameId = nameIdFormat === "persistent" ? session.user.id
    : nameIdFormat === "transient" ? `tr_${crypto.randomUUID().replace(/-/g, "")}` : session.user.email;
  if (!nameId || nameId.length > 256) return denied("no-nameid");
  const authenticatedAt = new Date(session.session.createdAt);
  if (!Number.isFinite(authenticatedAt.getTime()) || authenticatedAt.getTime() > now.getTime() + ISSUE_INSTANT_SKEW_MS) {
    return denied("invalid-session-time");
  }

  let disclosed: Record<string, unknown> | undefined;
  const response = await auditStandaloneOperation(context.env, "saml.assertion.issue", auditPath, async () => {
    if (request) {
      const claimed = await claimRequest(context.env, provider.id, request);
      if (!claimed) {
        console.error("SAML SSO rejected", { stage: "replayed-request" });
        return {
          response: denied("replayed-request", Response.json({ error: GENERIC_REJECTION }, { status: 400 })),
          actorUserId: session.user.id,
          targetUserId: provider.id,
        };
      }
    }

    const sessionId = sessionUserId(session);
    const sessionToken = protocolSessionToken(session);
    const hook = await executeInlineHooks(context.env, "saml.pre_issue", {
      userId: session.user.id, sessionId, entityId: provider.entityId, subject: policySubject,
    }).catch((error: unknown) => {
      if (error instanceof Error && /no such table: inline_hooks\b/i.test(error.message)) return null;
      throw error;
    });
    if (hook && !hook.allowed) {
      return { response: denied("inline-hook-denied", reject(context, "inline-hook-denied", 403)), actorUserId: session.user.id, targetUserId: provider.id };
    }
    const released = await samlAttributeRelease(
      context.env,
      sessionToken,
      sessionId,
      session.user.id,
      policySubject,
    );
    const attributes = await mappedSamlAttributes(context.env, provider.id, session.user.id, released);
    for (const { name, value } of hook?.addedSamlAttributes ?? []) {
      attributes.push({ name, value, nameFormat: nameFormatFor(name) });
    }
    // A transient NameID must remain recognizable for logout while the browser's idle deadline moves.
    const sloDeadline = provider.sloUrl && provider.nameIdFormat === "transient" && sessionToken
      ? await sessionAbsoluteDeadline(context.env, sessionToken) : new Date(session.session.expiresAt);
    const sessionIndex = await issueSamlSessionIndex(context.env, provider, sessionId, nameId, sloDeadline)
      ?? `id${crypto.randomUUID().replaceAll("-", "")}`;
    const params: SamlResponseParams = {
      requestId: request ? request.id : null,
      acsUrl: targetAcsUrl,
      serviceProviderEntityId: provider.entityId,
      relayState,
      subject: { nameId, nameIdFormat, sessionId, sessionIndex, authenticatedAt },
      signing,
      lifetimeSeconds: policy ? policyTtlSeconds(policy, 5 * 60) : undefined,
      attributes: attributes.length > 0 ? attributes : undefined,
    };
    const encryption = await loadSamlEncryptionSettings(context.env, provider.id);
    if (encryption?.encryptAssertions && !encryption.encryptionCertificate.trim()) {
      throw new Error("SAML assertion encryption is enabled without a certificate");
    }
    const issued = encryption?.encryptAssertions
      ? await buildEncryptedSamlPost(params, encryption.encryptionCertificate)
      : await buildSignedSamlResponse(params);
    await recordAppIssuance(
      context.env,
      policySubject,
      session.user.id,
      "saml",
      policy?.enforcementMode ?? "enforce",
    );
    if (sessionToken) {
      await recordSamlSpSession(context.env, {
        userId: session.user.id, sessionToken, spId: provider.id, entityId: provider.entityId,
        nameId, nameIdFormat: NAME_ID_FORMATS[nameIdFormat], sessionIndex, sloUrl: provider.sloUrl ?? null,
      }).catch((error: unknown) => {
        if (!(error instanceof Error) || !/no such table: saml_active_sessions\b/i.test(error.message)) {
          console.error("SAML SP session recording failed", { error: error instanceof Error ? error.name : "UnknownError" });
        }
      });
    }
    disclosed = assertionFields(nameId, attributes);
    return {
      response: postResponse(issued, targetAcsUrl),
      actorUserId: session.user.id,
      targetUserId: provider.id,
    };
  });
  if (response.ok && disclosed) {
    disclose(context.env, policySubject, session.user.id, "saml", disclosed);
    recordAppActivity(context.env, { userId: session.user.id, subject: policySubject, kind: "issuance", method: "saml" });
  }
  return response;
}

samlProtocolRoutes.get(SAML_SSO_PATH, async (context) => {
  const now = new Date();
  try {
    const signing = await loadSamlIdpSigningMaterial(context.env);
    if (!signing) {
      console.error("SAML SSO rejected: signing material is not configured");
      return context.json({ error: UNAVAILABLE }, 503);
    }

    const strictParams = parseStrictRedirectParams(context.req.url);
    if (!strictParams) return reject(context, "invalid-query");
    const encodedRequest = strictParams.get("SAMLRequest");
    if (!encodedRequest) return reject(context, "missing-message");

    let provisional: ParsedSamlAuthnRequest;
    try {
      provisional = parseSamlAuthnRequest(await inflateSamlMessage(encodedRequest));
    } catch {
      return reject(context, "invalid-message");
    }

    const provider = await getEnabledSamlServiceProviderByEntityId(context.env, provisional.issuer);
    if (!provider) {
      console.error("SAML SSO rejected: issuer is not an enabled registration", { stage: "unregistered-issuer" });
      return context.json({ error: GENERIC_REJECTION }, 401);
    }

    const expectedDestination = expectedSsoDestination(context.env);
    const hasSignatureParam = strictParams.has("Signature") || strictParams.has("SigAlg");
    const mustVerifySignature = provider.wantAuthnRequestsSigned !== false || hasSignatureParam;

    let request: ParsedSamlAuthnRequest;
    let relayState: string | null;

    if (mustVerifySignature) {
      let trustedKey: CryptoKey;
      try {
        trustedKey = await importSamlServiceProviderTrustedKey(provider.signingCertificate);
      } catch {
        return reject(context, "invalid-sp-certificate");
      }
      const verified = await verifySamlRedirectSignature(context.req.url, trustedKey);
      if (!verified || verified.samlRequest !== encodedRequest) {
        return reject(context, "binding-signature");
      }
      request = parseSamlAuthnRequest(await inflateSamlMessage(verified.samlRequest));
      relayState = verified.relayState;
      // SAML 2.0 Bindings §3.4.5.2: Destination is REQUIRED on signed Redirect AuthnRequests.
      if (request.destination !== expectedDestination) {
        return reject(context, "destination");
      }
    } else {
      request = provisional;
      relayState = strictParams.get("RelayState") ?? null;
      if (request.destination !== null && request.destination !== expectedDestination) {
        return reject(context, "destination");
      }
    }

    if (request.id.length === 0 || request.issuer !== provider.entityId) {
      return reject(context, "verified-mismatch");
    }
    if (!isFreshIssueInstant(request.issueInstant, now)) {
      return reject(context, "stale-request");
    }
    if (request.forceAuthn) return reject(context, "force-authn-unsupported");

    return await authorizeAndIssueSamlResponse({
      context,
      provider,
      signing,
      now,
      auditPath: SAML_SSO_PATH,
      request,
      relayState,
    });
  } catch (error) {
    console.error("SAML SSO rejected: unexpected failure", {
      stage: "unexpected",
      name: error instanceof Error ? error.name : "UnknownError",
    });
    return context.json({ error: GENERIC_REJECTION }, 500);
  }
});

samlProtocolRoutes.post(SAML_SSO_PATH, async (context) => {
  const now = new Date();
  try {
    const signing = await loadSamlIdpSigningMaterial(context.env);
    if (!signing) {
      console.error("SAML POST SSO rejected: signing material is not configured");
      return context.json({ error: UNAVAILABLE }, 503);
    }

    const params = await postParams(context);
    if (!params) return reject(context, "invalid-post-params");
    const encodedRequest = params.get("SAMLRequest")!;
    const relayState = params.get("RelayState");

    let request: ParsedSamlAuthnRequest;
    try {
      request = parseSamlAuthnRequest(decodePostSamlMessage(encodedRequest));
    } catch {
      return reject(context, "invalid-message");
    }

    const provider = await getEnabledSamlServiceProviderByEntityId(context.env, request.issuer);
    if (!provider) {
      console.error("SAML POST SSO rejected: issuer is not an enabled registration", { stage: "unregistered-issuer" });
      return context.json({ error: GENERIC_REJECTION }, 401);
    }
    // POST binding carries no transport signature; allowed only for SPs configured with wantAuthnRequestsSigned === false.
    if (provider.wantAuthnRequestsSigned !== false) {
      return reject(context, "unsigned-post-disallowed", 400);
    }

    if (request.id.length === 0 || request.issuer !== provider.entityId) {
      return reject(context, "verified-mismatch");
    }
    if (!isFreshIssueInstant(request.issueInstant, now)) {
      return reject(context, "stale-request");
    }
    const expectedDestination = expectedSsoDestination(context.env);
    if (request.destination !== null && request.destination !== expectedDestination) {
      return reject(context, "destination");
    }
    if (request.forceAuthn) return reject(context, "force-authn-unsupported");

    return await authorizeAndIssueSamlResponse({
      context,
      provider,
      signing,
      now,
      auditPath: SAML_SSO_PATH,
      request,
      relayState,
    });
  } catch (error) {
    console.error("SAML POST SSO rejected: unexpected failure", {
      stage: "unexpected",
      name: error instanceof Error ? error.name : "UnknownError",
    });
    return context.json({ error: GENERIC_REJECTION }, 500);
  }
});

async function singleLogout(context: Context<{ Bindings: Env }>) {
  const redirect = context.req.method === "GET";
  const params = redirect ? parseStrictRedirectParams(context.req.url) : await postParams(context);
  const encoded = params?.get("SAMLRequest");
  if (!params || !encoded) return reject(context, "invalid-logout-binding");
  let request;
  try {
    request = parseSamlLogoutRequest(redirect ? await inflateSamlMessage(encoded) : decodePostSamlMessage(encoded));
  } catch {
    return reject(context, "invalid-logout-request");
  }
  const now = new Date();
  if (!isFreshIssueInstant(request.issueInstant, now) || (request.notOnOrAfter && request.notOnOrAfter <= now)) {
    return reject(context, "stale-logout-request");
  }
  const provider = await getEnabledSamlServiceProviderByEntityId(context.env, request.issuer);
  if (!provider) return reject(context, "unregistered-issuer", 401);
  const destination = provider.sloUrl;
  if (!destination) return reject(context, "missing-slo-url");
  const signed = provider.wantAuthnRequestsSigned !== false || params.has("Signature") || params.has("SigAlg");
  const expected = `${new URL(context.env.AUTH_BASE_URL).origin}${SAML_SLO_PATH}`;
  if ((signed || request.destination !== null) && request.destination !== expected) return reject(context, "destination");
  let relayState = params.get("RelayState") ?? null;
  if (signed) {
    if (!redirect) return reject(context, "unsigned-post-disallowed");
    const key = await importSamlServiceProviderTrustedKey(provider.signingCertificate).catch(() => null);
    const verified = key && await verifySamlRedirectSignature(context.req.url, key);
    if (!verified || verified.samlRequest !== encoded) return reject(context, "binding-signature");
    relayState = verified.relayState;
  }
  const signing = await loadSamlIdpSigningMaterial(context.env);
  if (!signing) return context.json({ error: UNAVAILABLE }, 503);
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (session && !await matchesSamlSession(context.env, provider, request, session)) {
    return reject(context, "logout-subject-mismatch");
  }
  if (!await claimRequest(context.env, provider.id, request)) return reject(context, "replayed-logout");
  return auditStandaloneOperation(context.env, "saml.slo.completed", SAML_SLO_PATH, async () => {
    const issued = await buildSignedLogoutResponse({ destination, requestId: request.id, signing, relayState });
    const response = postResponse(issued, destination);
    if (session) {
      // A missing optional OAuth table must not prevent local session revocation.
      const snapshot = await appSessionSnapshot(context.env, session.user.id).catch(() => undefined);
      await revokeBoundSession(context.env, session.session.token, session.user.id);
      await logoutUserFromApps(context.env, session.user.id, { reason: "saml.slo", snapshot });
      const cookie = (await auth.$context).authCookies.sessionToken;
      response.headers.append("Set-Cookie", `${cookie.name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${cookie.attributes.secure ? "; Secure" : ""}`);
    }
    return { response, actorUserId: session?.user.id, targetUserId: provider.id };
  });
}

samlProtocolRoutes.get(SAML_SLO_PATH, singleLogout);
samlProtocolRoutes.post(SAML_SLO_PATH, singleLogout);

/** IdP-Initiated SSO for an enabled SAML application. */
samlProtocolRoutes.get(SAML_LOGIN_PATH, async (context) => {
  const now = new Date();
  try {
    const signing = await loadSamlIdpSigningMaterial(context.env);
    if (!signing) {
      console.error("SAML IdP-initiated SSO rejected: signing material is not configured");
      return context.json({ error: UNAVAILABLE }, 503);
    }

    const slug = context.req.param("slug");
    if (!slug || slug.length > 128) {
      return context.json({ error: GENERIC_REJECTION }, 404);
    }
    const query = new URL(context.req.url).searchParams;
    if (query.getAll("RelayState").length > 1) return reject(context, "duplicate-relay-state");
    const relayState = query.get("RelayState");
    if (relayState !== null && new TextEncoder().encode(relayState).length > MAX_RELAY_STATE_BYTES) {
      return reject(context, "oversized-relay-state");
    }

    const app = await context.env.DB.prepare(
      `SELECT slug, binding FROM applications
       WHERE slug = ? AND protocol = 'saml' AND enabled = 1 LIMIT 1`,
    ).bind(slug).first<{ slug: string; binding: string | null }>();
    if (!app || !app.binding) {
      return context.json({ error: GENERIC_REJECTION }, 404);
    }

    const provider = await getEnabledSamlServiceProviderByEntityId(context.env, app.binding);
    if (!provider) {
      return context.json({ error: GENERIC_REJECTION }, 404);
    }

    return await authorizeAndIssueSamlResponse({
      context,
      provider,
      signing,
      now,
      auditPath: context.req.path,
      request: null,
      relayState,
    });
  } catch (error) {
    console.error("SAML IdP-initiated SSO rejected: unexpected failure", {
      stage: "unexpected",
      name: error instanceof Error ? error.name : "UnknownError",
    });
    return context.json({ error: GENERIC_REJECTION }, 500);
  }
});

/** Public, unsigned protocol metadata for service provider configuration. */
samlProtocolRoutes.get("/saml/metadata", async (context) => {
  const url = new URL(context.req.url);
  const edgeCached = await cachedProtocolDocument(url);
  if (edgeCached) return edgeCached;
  const signing = await loadSamlIdpSigningMaterial(context.env);
  if (!signing) {
    return context.json({ error: UNAVAILABLE }, 503);
  }
  context.header("Cache-Control", "no-store");
  context.header("Content-Type", "application/samlmetadata+xml; charset=utf-8");
  const metadata = buildSamlIdpMetadata({
    entityId: signing.entityId,
    certificate: signing.certificate,
    ssoUrl: expectedSsoDestination(context.env),
    previousCertificate: signing.previousCertificate,
  });
  await storeProtocolDocument(url, new Response(metadata, {
    status: 200,
    headers: { "Content-Type": "application/samlmetadata+xml; charset=utf-8" },
  }));
  return context.body(metadata, 200);
});

function reject(
  context: Context<{ Bindings: Env }>,
  stage: string,
  status: 400 | 401 | 403 = 400,
) {
  console.error("SAML SSO rejected", { stage });
  return context.json({ error: GENERIC_REJECTION }, status);
}

type SamlSession = Awaited<ReturnType<ReturnType<typeof createAuth>["api"]["getSession"]>>;

function sessionUserId(session: NonNullable<SamlSession>): string {
  const inner = (session as { session?: { id?: unknown } }).session;
  return typeof inner?.id === "string" && inner.id.length > 0 ? inner.id : crypto.randomUUID();
}

/** The switch context is keyed by the raw session token. */
function protocolSessionToken(session: NonNullable<SamlSession>): string | null {
  const inner = (session as { session?: { token?: unknown } }).session;
  return typeof inner?.token === "string" && inner.token.length > 0 ? inner.token : null;
}

export function expectedSsoDestination(env: Env): string {
  const base = new URL(env.AUTH_BASE_URL);
  return `${base.origin}${SAML_SSO_PATH}`;
}

/**
 * Load the IdP signing pair from configuration, with rotation support: the
 * previous key pair stays valid during the overlap window, so tokens signed
 * by either key verify against the published pair set. Private material is
 * kept in WebCrypto only. SAML_IDP_PREVIOUS_SIGNING_CERTIFICATE and
 * SAML_IDP_PREVIOUS_SIGNING_PRIVATE_KEY are optional during a rotation.
 */
export async function loadSamlIdpSigningMaterial(env: Env): Promise<SamlSigningMaterial | null> {
  const entityId = env.SAML_IDP_ENTITY_ID;
  if (!entityId) {
    console.error("SAML IdP signing material cannot be used without SAML_IDP_ENTITY_ID");
    return null;
  }
  const active = await loadKeyPair(env, env.SAML_IDP_SIGNING_CERTIFICATE, env.SAML_IDP_SIGNING_PRIVATE_KEY);
  if (!active) return null;
  const previous = await loadKeyPair(env, env.SAML_IDP_PREVIOUS_SIGNING_CERTIFICATE, env.SAML_IDP_PREVIOUS_SIGNING_PRIVATE_KEY);
  if (previous) {
    return { entityId, certificate: active.certificate, privateKey: active.privateKey, previousCertificate: previous.certificate };
  }
  return { entityId, certificate: active.certificate, privateKey: active.privateKey };
}

async function loadKeyPair(_env: Env, certificate: string | undefined, privateKeyPem: string | undefined): Promise<SamlSigningMaterial | null> {
  if (!certificate || !privateKeyPem) return null;
  try {
    const privateKey = await importSamlIdpPrivateKey(privateKeyPem);
    const publicKey = await importSamlServiceProviderTrustedKey(certificate, { now: null });
    const probe = new TextEncoder().encode("SAML IdP signing key check");
    const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, probe);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, probe)) {
      console.error("SAML IdP signing material failed the private-key/certificate match check");
      return null;
    }
    return { entityId: "", certificate, privateKey };
  } catch (error) {
    console.error("SAML IdP signing material is configured but unusable", {
      name: error instanceof Error ? error.name : "UnknownError",
      message: error instanceof Error ? error.message : "no message",
    });
    return null;
  }
}
