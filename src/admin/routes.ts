import { Hono } from "hono";
import type { Env } from "../env";
import { auditRoutes } from "../audit/routes";
import { samlAdminRoutes } from "../saml/routes";
import { scimAdminRoutes } from "../scim/routes";
import { directoryRoutes } from "./directory";
import { wsfedAdminRoutes } from "../wsfed/routes";
import { swaAdminRoutes } from "../swa/routes";
import { accessPolicyRoutes } from "../access/routes";
import { usageRoutes } from "./usage";
import { deviceCheckRoutes } from "../security/device-check-routes";
import { accountAdminRoutes } from "../accounts/admin";
import { objectAttributeRoutes } from "../objects/attribute-routes";
import { policyRoutes } from "../policies/routes";
import { notificationRuleRoutes } from "../policies/notification-routes";
import { claimReleasePolicyRoutes } from "../claims/release-policy-routes";
import { applicationAdminRoutes } from "../applications/admin";
import { oidcClientRoutes } from "../applications/oidc-clients";
import { logoutApprovalRoutes } from "../oauth/logout-approvals-routes";
import { integrationRoutes } from "../applications/integration-routes";
import { appGrantRoutes } from "../security/app-grants-routes";
import { appActivityRoutes } from "../applications/activity-routes";
import { userDetailRoutes } from "../users/admin-routes";
import { userRemovalRoutes } from "../users/removal-routes";
import { networkAdminRoutes } from "../network/routes";
import { overviewRoutes } from "../users/overview-routes";
import { locationAdminRoutes } from "../security/location-routes";
import { deliveryRoutes } from "../delivery/routes";
import { settingsRoutes } from "../settings/routes";
import { mfaAdminRoutes } from "../mfa/admin-routes";
import { passwordRulesRoutes } from "../policies/password-rules-routes";
import { integrationsAdminRoutes } from "../integrations/admin-routes";
import { provisioningRoutes } from "../provisioning/routes";
import { entitlementRoutes } from "../entitlements/routes";
import { federationAdminRoutes } from "../federation/admin-routes";
import { x509AdminRoutes } from "../x509/routes";
import { oidcSecurityProfileAdminRoutes } from "../oauth/par";
import { jwtBearerAdminRoutes } from "../token/jwt-bearer-jag";
import { customAuthServerAdminRoutes } from "../cas/server";
import { swaVaultAdminRoutes } from "../swa/vault";
import { inboundSamlAdminRoutes } from "../federation/saml-inbound";
import { directoryConnectorAdminRoutes } from "../connectors/ldap-bridge";
import { radiusAdminRoutes } from "../connectors/radius-gateway";
import { oppAdminRoutes } from "../opp/routes";
import { groupRulesAdminRoutes } from "../groups/rules-routes";
import { igaAdminRoutes } from "../iga/routes";
import { devicePostureAdminRoutes } from "../posture/routes";
import { registrationAdminRoutes } from "../registration/routes";
import { delegatedAdminRoutes } from "../security/delegated-rbac";
import { inlineHooksAdminRoutes } from "../hooks/inline-hooks";
import { workflowsAdminRoutes } from "../hooks/workflows";
import { siemAdminRoutes } from "../siem/streaming";
import { accessGatewayAdminRoutes } from "../gateway/proxy";
import { pamAdminRoutes } from "../pam/routes";

export const adminRoutes = new Hono<{ Bindings: Env }>();

// Hono merges sub-router middleware into the parent. Limit wildcard handlers
// to the paths owned by their original sub-router.
function scopeAdminMiddleware(router: Hono<{ Bindings: Env }>, ...prefixes: string[]) {
  const scoped = new Hono<{ Bindings: Env }>();
  for (const route of router.routes) {
    if (route.path === "/*") {
      for (const prefix of prefixes) scoped.all(`${prefix}/*`, route.handler);
    } else {
      scoped.on(route.method, route.path, route.handler);
    }
  }
  return scoped;
}

adminRoutes.route("/", integrationsAdminRoutes);
adminRoutes.route("/", provisioningRoutes);
adminRoutes.route("/", entitlementRoutes);
adminRoutes.route("/", auditRoutes);
adminRoutes.route("/", samlAdminRoutes);
adminRoutes.route("/", scimAdminRoutes);
adminRoutes.route("/", directoryRoutes);
adminRoutes.route("/", wsfedAdminRoutes);
adminRoutes.route("/", swaAdminRoutes);
adminRoutes.route("/", accessPolicyRoutes);
adminRoutes.route("/", usageRoutes);
adminRoutes.route("/", deviceCheckRoutes);
adminRoutes.route("/", accountAdminRoutes);
adminRoutes.route("/", objectAttributeRoutes);
adminRoutes.route("/", policyRoutes);
adminRoutes.route("/", notificationRuleRoutes);
adminRoutes.route("/", claimReleasePolicyRoutes);
adminRoutes.route("/", applicationAdminRoutes);
adminRoutes.route("/", oidcClientRoutes);
adminRoutes.route("/", logoutApprovalRoutes);
adminRoutes.route("/", integrationRoutes);
adminRoutes.route("/", appGrantRoutes);
adminRoutes.route("/", appActivityRoutes);
adminRoutes.route("/", userDetailRoutes);
adminRoutes.route("/", userRemovalRoutes);
adminRoutes.route("/", networkAdminRoutes);
adminRoutes.route("/", overviewRoutes);
adminRoutes.route("/", locationAdminRoutes);
adminRoutes.route("/", deliveryRoutes);
adminRoutes.route("/", settingsRoutes);
adminRoutes.route("/", passwordRulesRoutes);
adminRoutes.route("/", mfaAdminRoutes);
adminRoutes.route("/", federationAdminRoutes);
adminRoutes.route("/", x509AdminRoutes);
adminRoutes.route("/", oidcSecurityProfileAdminRoutes);
adminRoutes.route("/", jwtBearerAdminRoutes);
adminRoutes.route("/", customAuthServerAdminRoutes);
adminRoutes.route("/", swaVaultAdminRoutes);
adminRoutes.route("/", inboundSamlAdminRoutes);
adminRoutes.route("/", directoryConnectorAdminRoutes);
adminRoutes.route("/", radiusAdminRoutes);
adminRoutes.route("/", scopeAdminMiddleware(oppAdminRoutes, "/opp-agents"));
adminRoutes.route("/", groupRulesAdminRoutes);
adminRoutes.route("/", igaAdminRoutes);
adminRoutes.route("/", devicePostureAdminRoutes);
adminRoutes.route("/", scopeAdminMiddleware(registrationAdminRoutes, "/registration", "/progressive-profiling"));
adminRoutes.route("/", delegatedAdminRoutes);
adminRoutes.route("/", inlineHooksAdminRoutes);
adminRoutes.route("/", workflowsAdminRoutes);
adminRoutes.route("/", siemAdminRoutes);
adminRoutes.route("/", scopeAdminMiddleware(accessGatewayAdminRoutes, "/access-gateway-apps"));
adminRoutes.route("/", pamAdminRoutes);
