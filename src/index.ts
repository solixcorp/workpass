import { Hono } from "hono";
import type { Env } from "./env";
import { adminRoutes } from "./admin/routes";
import { bootstrapRoutes } from "./admin/bootstrap";
import { migrationRoutes } from "./admin/migrations";
import { samlCertificateReissueRoutes } from "./saml/reissue-routes";
import { inboundScimRoutes } from "./scim/server";
import { authRoutes } from "./auth/routes";
import { webfingerRoutes } from "./oidc/webfinger";
import { trustedDeviceRoutes } from "./security/trusted-device-routes";
import { lockdownRoutes } from "./security/lockdown-routes";
import { stepUpRoutes } from "./security/step-up-routes";
import { appOpeningRoutes } from "./access/app-opening-routes";
import { cleanupAppOpenings } from "./access/app-opening-store";
import { cleanupAppActivity } from "./applications/activity-store";
import { cleanupStepUpChallenges } from "./security/step-up";
import { cleanupLoginCodes } from "./auth/login-codes";
import { recoveryRoutes } from "./security/account-recovery-routes";
import { cleanupRecoveryTokens } from "./security/account-recovery";
import { cleanupFingerprintData } from "./security/fingerprint-retention";
import { cleanupIpIntel } from "./network/ip-intel-store";
import { cleanupSessionNetworkBindings } from "./security/session-geo-binding";
import { cleanupSamlRequestClaims } from "./saml/request-claims";
import { cleanupSwaGrants } from "./swa/applications";
import { samlProtocolRoutes } from "./saml/protocol-routes";
import { wsfedProtocolRoutes } from "./wsfed/routes";
import { consentRoutes } from "./pages/consent";
import { oidcSignInRoutes } from "./pages/sign-in";
import { swaUserRoutes } from "./swa/routes";
import { mfaRoutes } from "./mfa/duo-routes";
import { cleanupEnrollGates, mfaEnrollGateRoutes } from "./mfa/enroll-gate";
import { mfaEnrollRoutes } from "./mfa/enroll-routes";
import { opaqueRoutes } from "./auth/opaque-routes";
import { passwordChangeRoutes } from "./auth/password-change-routes";
import { idxRoutes } from "./auth/idx-routes";
import { workpassRoutes } from "./auth/workpass-routes";
import { activationRoutes } from "./auth/activation-routes";
import { cleanupActivationTokens } from "./security/account-activation";
import { cleanupSignOutLinks, signOutLinkRoutes } from "./security/sign-out-link";
import { cleanupSessionMfaProofs } from "./mfa/second-factor";
import { oauth1Routes } from "./oauth1/routes";
import { cleanupOAuth1Temporaries } from "./oauth1/store";
import { deviceFlowRoutes } from "./oauth/device-routes";
import { cibaRoutes } from "./oauth/ciba-routes";
import { cleanupDeviceGrants } from "./oauth/device-flow";
import { cleanupCibaRequests } from "./oauth/ciba";
import { ssfReceiverRoutes } from "./ssf/routes";
import { ssfSenderRoutes, cleanupSsfDeliveries } from "./ssf/sender-routes";
import { cleanupSsfInbox } from "./ssf/inbox";
import { attemptPendingSSFDispatch } from "./ssf/dispatch";
import { accountRoutes } from "./accounts/routes";
import { applicationUserRoutes } from "./applications/user";
import { applicationIconRoutes } from "./applications/icon-routes";
import { pictureRoutes } from "./users/picture-public-routes";
import { cleanupAccountSessionContexts, cleanupAccountInvitations } from "./accounts/store";
import { dispatchPendingScimOperations } from "./scim/executor";
import { expireScimLeases } from "./scim/operations";
import { devMockRoutes } from "./dev/mock-mail";
import { accessRequestAdminRoutes, accessRequestUserRoutes } from "./access/request-routes";
import { cleanupAccessRequests } from "./access/requests";
import { backupAuditEvents } from "./audit/backup";
import { sealAuditCheckpoints } from "./audit/checkpoints";
import { finalizeAbandonedAuditEvents } from "./audit/store";
import { hibpRoutes } from "./policies/hibp-routes";
import { dispatchPendingEventNotifications } from "./policies/notifications";
import { applySettings } from "./settings/store";
import { organizationLogoRoutes } from "./settings/routes";

import { meRoutes } from "./users/me-routes";
import { profileIdentityRoutes } from "./users/profile-identity-routes";
import { cleanupProfileEmailChanges } from "./users/profile-change-schema";
import { meDetailsRoutes } from "./users/me-details-routes";
import { activityDetailRoutes } from "./users/activity-detail-routes";
import { appSessionsRoutes } from "./users/app-sessions-routes";
import { locationPublicRoutes } from "./security/location-routes";
import { federationProtocolRoutes } from "./federation/protocol-routes";
import { auditRequestContext, reportRequestFailure } from "./audit/request-context";
import { traceRequest } from "./audit/trace-response";
import { parRoutes } from "./oauth/par";
import { cleanupAdvancedOidcState } from "./oauth/advanced-oidc-schema";
import { x509AuthRoutes } from "./x509/routes";
import { cleanupJwtBearerReplay, jwtBearerProtocolRoutes } from "./token/jwt-bearer-jag";
import { pushMfaRoutes } from "./mfa/push-routes";
import { cleanupPushChallenges, cleanupPushPairings } from "./mfa/push-schema";
import { cleanupDbscChallenges, dbscRoutes } from "./security/dbsc";
import { customAuthServerPublicRoutes } from "./cas/server";
import { cleanupCustomAuthCodes } from "./cas/schema";
import { samlIdpSloRoutes } from "./saml/idp-slo";
import { swaVaultUserRoutes } from "./swa/vault";
import { swaExtensionRoutes } from "./swa/extension-bundle";
import { cleanupInboundSamlRequests, inboundSamlProtocolRoutes } from "./federation/saml-inbound";
import { directoryConnectorAgentRoutes } from "./connectors/ldap-bridge";
import { radiusAuthRoutes } from "./connectors/radius-gateway";
import { cleanupRadiusNonces } from "./connectors/schema";
import { oppAgentPollRoutes } from "./opp/routes";
import { igaUserRoutes } from "./iga/routes";
import { cleanupIgaState } from "./iga/schema";
import { devicePostureIngestRoutes } from "./posture/routes";
import { cleanupDevicePostureState } from "./posture/schema";
import { registrationPublicAndUserRoutes } from "./registration/routes";
import { accessGatewayPublicRoutes } from "./gateway/proxy";
import { pamUserAndBastionRoutes } from "./pam/routes";
import { cleanupPamState } from "./pam/schema";
import { cleanupHooksWorkflowsLogs } from "./hooks/schema";
import { flushSiemStreams } from "./siem/streaming";
import { reconcileGroupRules } from "./groups/rules-engine";
import { edgeClientIp } from "./security/cidr";
import { settleBrowserDevice } from "./security/browser-device";
import { refuseUnidentifiedClient } from "./security/unidentified-client";
import { createAuth } from "./auth/config";
import { useSession } from "./security/session-lifetime";

const app = new Hono<{ Bindings: Env }>();

// Global security headers applied to every response. Per-route CSP (set in
// individual handlers) is preserved; these are the common baseline that does
// not depend on the rendered content.
app.use("*", async (context, next) => {
  await next();
  context.header("X-Content-Type-Options", "nosniff");
  context.header("X-Frame-Options", "DENY");
  context.header("X-Robots-Tag", "noindex, nofollow");
  context.header("X-XSS-Protection", "0");
  context.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  context.header("Referrer-Policy", context.res.headers.get("Referrer-Policy") ?? "no-referrer");
});

app.route("/", organizationLogoRoutes);

// Admin-stored settings take the place of the matching deployment variables
// for the rest of the request (cached for 30 seconds per isolate).
app.use("*", async (context, next) => {
  if (context.req.path !== "/health") context.env = await applySettings(context.env);
  await next();
});

// Every path that issues a session (password, codes, passkey, federation, certificates, 2FA
// rotation) is told which browser it went to here, after its own response is built.
app.use("*", async (context, next) => {
  await next();
  await settleBrowserDevice(context);
});

// Before any route reads the account: a sign-in starts only from a client that says what it is.
app.use("*", refuseUnidentifiedClient);

// A browser includes Sec-Fetch-User on a document navigation activated by the user.
// Protocol requests from applications, callbacks and background renewal lack it.
app.use("*", async (context, next) => {
  const request = context.req.raw;
  const path = context.req.path.replace(/\/+$/, "");
  if (request.headers.get("sec-fetch-user") === "?1" && request.headers.get("sec-fetch-mode") === "navigate" &&
      (/^\/(?:api\/auth\/oauth2|oauth2\/(?!v1\/)[^/]+)\/authorize$/.test(path) || path === "/saml/sso" ||
        path.startsWith("/saml/login/") || path === "/wsfed/signin" || path.startsWith("/api/swa/launch/") ||
        path.startsWith("/api/gateway/proxy/")) && request.headers.has("cookie")) {
    const acting = await createAuth(context.env).api.getSession({ headers: request.headers });
    if (acting) {
      const refusal = await useSession(context.env, request, acting);
      if (refusal) return refusal;
    }
  }
  await next();
});

app.onError((error, context) => {
  reportRequestFailure(error);
  return context.json({ error: "Internal server error" }, 500);
});

app.get("/health", (context) =>
  context.json({ status: "ok", runtime: "cloudflare-workers" }),
);

app.get("/", (context) =>
  context.json({
    service: "Internal Auth",
    status: "ready",
    documentation:
      "https://github.com/solixcorp/internal-auth/blob/main/docs/api/backend-api-v1.md",
    openidConfiguration: "/.well-known/openid-configuration",
  }),
);

// Device-flow and CIBA routers claim their /api/auth/... protocol paths
// BEFORE authRoutes: the audit middleware at src/auth/routes.ts consumes every
// /api/auth/* request (it proxies unknown paths straight into better-auth's
// 404), so these must be matched first. Their inner handlers audit and
// authenticate themselves (src/oauth/*-routes.ts).
app.route("/", deviceFlowRoutes);
app.route("/", cibaRoutes);
app.route("/", passwordChangeRoutes);
app.route("/", parRoutes);
app.route("/", x509AuthRoutes);
app.route("/", jwtBearerProtocolRoutes);
app.route("/", authRoutes);
app.route("/", samlProtocolRoutes);
app.route("/", wsfedProtocolRoutes);
app.route("/", consentRoutes);
app.route("/", oidcSignInRoutes);
app.route("/", swaUserRoutes);
// The MFA sub-router declares /mfa/... paths; the public surface is /api/mfa/...,
// matching every caller, audit record, and document.
app.route("/api", mfaRoutes);
app.route("/api", pushMfaRoutes);
app.route("/api", mfaEnrollRoutes);
app.route("/api", mfaEnrollGateRoutes);
// OPAQUE sessions issue only after the login gate (banned accounts and the
// shared device-risk pipeline) passes; see src/auth/opaque-login.ts.
app.route("/", opaqueRoutes);
// Remediation-driven identify flow + public login config, and the WorkPass
// authorization-code round trip (BFF; tokens never reach the browser).
app.route("/", idxRoutes);
app.route("/", workpassRoutes);
app.route("/", customAuthServerPublicRoutes);
app.route("/", samlIdpSloRoutes);
app.route("/", swaVaultUserRoutes);
app.route("/", swaExtensionRoutes);
app.route("/", inboundSamlProtocolRoutes);
app.route("/", directoryConnectorAgentRoutes);
app.route("/", radiusAuthRoutes);
app.route("/api/opp", oppAgentPollRoutes);
app.route("/", igaUserRoutes);
app.route("/", devicePostureIngestRoutes);
app.route("/", registrationPublicAndUserRoutes);
app.route("/", accessGatewayPublicRoutes);
app.route("/", pamUserAndBastionRoutes);
app.route("/", activationRoutes);
app.route("/", signOutLinkRoutes);
app.route("/.well-known", webfingerRoutes);
app.route("/api/admin", adminRoutes);
app.route("/api/admin", bootstrapRoutes);
app.route("/api/security", trustedDeviceRoutes);
// Account lockdown: self-service and administrator emergency actions at
// /api/security/account-lockdown; see src/security/account-lockdown.ts.
app.route("/api/security", lockdownRoutes);
// Step-up challenge status for the acting session (second factor required
// after a risky decision); see src/security/step-up.ts.
app.route("/api/security", stepUpRoutes);
app.route("/", appOpeningRoutes((request, env, execution) => app.fetch(request, env, execution)));
app.route("/api/security", dbscRoutes);
// Admin-issued one-time recovery links and redemption for locked accounts;
// see src/security/account-recovery.ts.
app.route("/api/security", recoveryRoutes);
app.route("/_internal", migrationRoutes);
app.route("/_internal", samlCertificateReissueRoutes);
app.route("/", inboundScimRoutes);
// OAuth 1.0a and SSF routers fail closed on every request; they are reachable
// only when their feature flags are set.
app.route("/", oauth1Routes);
app.route("/", ssfReceiverRoutes);
app.route("/", ssfSenderRoutes);
app.route("/", accountRoutes);
app.route("/", applicationUserRoutes);
app.route("/", applicationIconRoutes);
app.route("/", pictureRoutes);
app.route("/", devMockRoutes);
app.route("/api/admin", accessRequestAdminRoutes);
app.route("/", accessRequestUserRoutes);
app.route("/", meRoutes);
app.route("/", profileIdentityRoutes);
app.route("/", meDetailsRoutes);
app.route("/", activityDetailRoutes);
app.route("/", appSessionsRoutes);
app.route("/", locationPublicRoutes);
app.route("/", federationProtocolRoutes);
// Breached-password range proxy for browser-side OPAQUE password rules.
app.route("/", hibpRoutes);

async function scheduled(
  controller: ScheduledController,
  env: Env,
  _context: ExecutionContext,
): Promise<void> {
  try {
    env = await applySettings(env);
  } catch (error) {
    console.error("Scheduled settings overlay failed", {
      job: "applySettings",
      name: error instanceof Error ? error.name : "UnknownError",
    });
  }
  const time = controller.scheduledTime;
  // Cleanup runs even when its related feature is disabled.
  const jobs: Array<[string, () => Promise<unknown>]> = [
    ["cleanupFingerprintData", () => cleanupFingerprintData(env, new Date(time))],
    ["cleanupIpIntel", () => cleanupIpIntel(env, new Date(time))],
    ["cleanupSessionNetworkBindings", () => cleanupSessionNetworkBindings(env, new Date(time))],
    ["cleanupStepUpChallenges", () => cleanupStepUpChallenges(env, new Date(time))],
    ["cleanupAppOpenings", () => cleanupAppOpenings(env, time)],
    ["cleanupAppActivity", () => cleanupAppActivity(env, time)],
    ["cleanupLoginCodes", () => cleanupLoginCodes(env, new Date(time))],
    ["cleanupRecoveryTokens", () => cleanupRecoveryTokens(env, new Date(time))],
    ["cleanupActivationTokens", () => cleanupActivationTokens(env, new Date(time))],
    ["cleanupProfileEmailChanges", () => cleanupProfileEmailChanges(env, new Date(time))],
    ["cleanupSignOutLinks", () => cleanupSignOutLinks(env, new Date(time))],
    ["cleanupSamlRequestClaims", () => cleanupSamlRequestClaims(env, new Date(time))],
    ["cleanupSwaGrants", () => cleanupSwaGrants(env, new Date(time))],
    ["cleanupSessionMfaProofs", () => cleanupSessionMfaProofs(env, new Date(time))],
    ["cleanupEnrollGates", () => cleanupEnrollGates(env, time)],
    ["cleanupOAuth1Temporaries", () => cleanupOAuth1Temporaries(env, time)],
    ["cleanupDeviceGrants", () => cleanupDeviceGrants(env, new Date(time))],
    ["cleanupCibaRequests", () => cleanupCibaRequests(env, new Date(time))],
    ["cleanupSsfInbox", () => cleanupSsfInbox(env.DB, time)],
    ["cleanupSsfDeliveries", () => cleanupSsfDeliveries(env, time)],
    ["attemptPendingSSFDispatch", () => attemptPendingSSFDispatch(env, time)],
    ["cleanupAccountSessionContexts", () => cleanupAccountSessionContexts(env, new Date(time))],
    ["cleanupAccountInvitations", () => cleanupAccountInvitations(env, new Date(time))],
    ["expireScimLeases", () => expireScimLeases(env, { now: new Date(time) })],
    ["dispatchPendingScimOperations", () => auditRequestContext.run({ ip: null, geo: null,
      waitUntil: (work) => _context.waitUntil(work) }, () => dispatchPendingScimOperations(env))],
    ["dispatchPendingEventNotifications", () => dispatchPendingEventNotifications(env, time)],
    ["cleanupAccessRequests", () => cleanupAccessRequests(env, time)],
    ["flushSiemStreams", () => flushSiemStreams(env)],
    ["reconcileGroupRules", () => reconcileGroupRules(env)],
    ["cleanupPushChallenges", () => cleanupPushChallenges(env, new Date(time))],
    ["cleanupPushPairings", () => cleanupPushPairings(env, time)],
    ["cleanupAdvancedOidcState", () => cleanupAdvancedOidcState(env, new Date(time))],
    ["cleanupJwtBearerReplay", () => cleanupJwtBearerReplay(env, new Date(time))],
    ["cleanupCustomAuthCodes", () => cleanupCustomAuthCodes(env, new Date(time))],
    ["cleanupInboundSamlRequests", () => cleanupInboundSamlRequests(env, new Date(time))],
    ["cleanupRadiusNonces", () => cleanupRadiusNonces(env, new Date(time))],
    ["cleanupIgaState", () => cleanupIgaState(env, new Date(time))],
    ["cleanupDevicePostureState", () => cleanupDevicePostureState(env, new Date(time))],
    ["cleanupDbscChallenges", () => cleanupDbscChallenges(env, new Date(time))],
    ["cleanupHooksWorkflowsLogs", () => cleanupHooksWorkflowsLogs(env, new Date(time))],
    ["cleanupPamState", () => cleanupPamState(env, new Date(time))],
    // Order matters: abandoned "started" rows are finalized first so sealing
    // and the backup export are not held back by them, and the keyed
    // checkpoint is sealed before the export so it reaches R2 the same run.
    ["finalizeAbandonedAuditEvents", () => finalizeAbandonedAuditEvents(env, time)],
    ["sealAuditCheckpoints", () => sealAuditCheckpoints(env, time)],
    ["backupAuditEvents", () => backupAuditEvents(env, time)],
  ];
  const fastDispatchJobs = new Set([
    "cleanupAppOpenings",
    "cleanupPushPairings",
    "attemptPendingSSFDispatch",
    "expireScimLeases",
    "dispatchPendingScimOperations",
    "dispatchPendingEventNotifications",
    "cleanupAccessRequests",
    "flushSiemStreams",
    "reconcileGroupRules",
  ]);
  const selectedJobs = controller.cron === "*/5 * * * *"
    ? jobs.filter(([job]) => fastDispatchJobs.has(job))
    : jobs;
  for (const [job, run] of selectedJobs) {
    try {
      await run();
    } catch (error) {
      console.error("Scheduled job failed", {
        job,
        name: error instanceof Error ? error.name : "UnknownError",
      });
    }
  }
}

// Make the same validated address available to all routes and Better Auth,
// which accepts a header name but cannot resolve Pseudo IPv4 on its own.
function normalizeEdgeRequest(request: Request): Request {
  const ip = edgeClientIp(request.headers);
  if (ip === request.headers.get("cf-connecting-ip")) return request;
  const headers = new Headers(request.headers);
  if (ip) headers.set("cf-connecting-ip", ip);
  else headers.delete("cf-connecting-ip");
  const normalized = new Request(request, { headers });
  // workerd preserves cf on copy. Other Fetch implementations may omit it.
  if (request.cf && !normalized.cf) Object.defineProperty(normalized, "cf", { value: request.cf });
  return normalized;
}

export default {
  fetch(request: Request, env: Env, context?: ExecutionContext) {
    const normalized = normalizeEdgeRequest(request);
    return traceRequest(normalized, env, context, () => app.fetch(normalized, env, context));
  },
  scheduled,
} satisfies ExportedHandler<Env>;
