/**
 * Protocol claim release for multi-account switching and custom object
 * attributes. The active account of the token's session and the acting
 * user's custom attributes are added as URI-namespaced, additive claims to
 * the surfaces that can consume them:
 *
 * - OIDC access tokens and ID tokens through the oauthProvider extension
 *   claim contributors (`claims.accessToken` / `claims.idToken`, which carry
 *   the `sid`-backed session id),
 * - the JWT plugin's `definePayload` (session token, full session),
 * - SAML assertion attributes (`buildSignedSamlResponse.attributes`).
 *
 * Scope-gated claims (`phone`, `groups`) release through the same extension on
 * top of the flag-gated base, only when the client was granted the scope; see
 * `scopeClaimsForSubject`.
 *
 * Everything fails closed: without the operator flags the helpers return
 * empty claims and the surfaces are byte-identical to pre-release behavior.
 * Only the acting user's attributes are released; group attributes stay
 * unreleased pending a per-application release policy.
 */

import type { Env } from "../env";
import { getObjectAttributes, type AttributeValue } from "../objects/attributes";
import { getSessionAccountContext } from "../accounts/store";
import { claimReleaseDecision, getClaimReleasePolicy, userAttributesForSubject } from "./release-policy";
import { entitlementsForSubject } from "../entitlements/store";

export async function entitlementClaimForSubject(env: Env, userId: string | null | undefined, subject: string | undefined): Promise<Record<string, unknown>> {
  if (!userId || !subject || !(await claimReleaseDecision(env, subject, "attributes"))) return {};
  const permitted = await userAttributesForSubject(env, subject, { entitlements: true });
  if (!("entitlements" in permitted)) return {};
  const keys = await entitlementsForSubject(env, subject, userId);
  return keys === null ? {} : { entitlements: keys };
}

/** URI namespace for released application claims: the configured IdP origin. */
export function claimNamespace(env: Env): string {
  return `${new URL(env.AUTH_BASE_URL).origin}/claims`;
}

export const ACTIVE_ACCOUNT_CLAIM_SUFFIX = "active-account";
export const ATTRIBUTES_CLAIM_SUFFIX = "attributes";

function accountClaimsEnabled(env: Env): boolean {
  return env.ENABLE_ACCOUNT_CLAIMS === "true";
}

function attributeClaimsEnabled(env: Env): boolean {
  return env.ENABLE_ATTRIBUTE_CLAIMS === "true";
}

/**
 * Structured claim for the session's active account. Resolves through the
 * stored session id (`sid`); a session that has never switched reads as no
 * claim at all, so single-account deployments without a switch keep the
 * token claims unchanged.
 */
export async function activeAccountClaim(
  env: Env,
  sessionId: string | null,
): Promise<{ [claim: string]: unknown }> {
  return await activeAccountClaimForSubject(env, sessionId, undefined);
}

/**
 * Subject-aware variant: the requesting application's policy narrows (an AND
 * with the global flags) whether the account claim flows to it. No policy
 * row keeps flag-only behavior.
 */
export async function activeAccountClaimForSubject(
  env: Env,
  sessionId: string | null,
  subject: string | undefined,
): Promise<{ [claim: string]: unknown }> {
  if (sessionId === null || !(await claimReleaseDecision(env, subject, "account"))) return {};
  const context = await getSessionAccountContext(env, sessionId);
  if (!context) return {};
  return {
    [`${claimNamespace(env)}/${ACTIVE_ACCOUNT_CLAIM_SUFFIX}`]: {
      id: context.account.id,
      name: context.account.name,
      role: context.role,
    },
  };
}

/** The acting user's custom object attributes as one flat JSON claim. */
export async function userAttributesClaim(
  env: Env,
  userId: string | null | undefined,
): Promise<{ [claim: string]: unknown }> {
  return await userAttributesClaimForSubject(env, userId, undefined);
}

/** Subject-aware variant of the attributes claim. */
export async function userAttributesClaimForSubject(
  env: Env,
  userId: string | null | undefined,
  subject: string | undefined,
): Promise<{ [claim: string]: unknown }> {
  if (!userId || !(await claimReleaseDecision(env, subject, "attributes"))) {
    return await Promise.resolve({});
  }
  const { attributes } = await getObjectAttributes(env, "user", userId);
  const filtered = await userAttributesForSubject(env, subject, attributes);
  if (Object.keys(filtered).length === 0) return {};
  return { [`${claimNamespace(env)}/${ATTRIBUTES_CLAIM_SUFFIX}`]: filtered };
}

/** The serialized-size ceiling for any released attribute bundle. */
const GROUP_BUNDLE_LIMIT = 4096;

/**
 * The account-attributes claim for the session's active account, reusing the
 * account kind gate. The set is primitive-bounded already; no allowlist is
 * applied for this kind.
 */
export async function accountAttributesClaimForSubject(
  env: Env,
  sessionId: string | null,
  subject: string | undefined,
): Promise<{ [claim: string]: unknown }> {
  if (sessionId === null || !(await claimReleaseDecision(env, subject, "accountAttributes"))) return {};
  const context = await getSessionAccountContext(env, sessionId);
  if (!context) return {};
  const { attributes } = await getObjectAttributes(env, "account", context.account.id);
  if (Object.keys(attributes).length === 0) return {};
  return { [`${claimNamespace(env)}/account-attributes`]: attributes };
}

/**
 * Group-attribute release: the user's own directory groups only, capped to a
 * deterministic 4 KiB bundle (ascending group id order) so a member of many
 * groups cannot blow up a token.
 */
export async function groupAttributesClaimForSubject(
  env: Env,
  userId: string | null | undefined,
  subject: string | undefined,
): Promise<{ [claim: string]: unknown }> {
  if (!userId || !(await claimReleaseDecision(env, subject, "groupAttributes"))) return {};
  const rows = await env.DB.prepare(
    `SELECT g.id, o.attributes
     FROM directory_group_members m
     JOIN directory_groups g ON g.id = m.group_id
     LEFT JOIN object_attributes o ON o.object_type = 'group' AND o.object_id = g.id
     WHERE m.user_id = ?
     ORDER BY g.id ASC LIMIT 100`,
  ).bind(userId).all<{ id: string; attributes: string | null }>();
  const bundle: Record<string, unknown> = {};
  let size = 0;
  for (const row of rows.results) {
    if (!row.attributes) continue;
    let attributes: unknown;
    try { attributes = JSON.parse(row.attributes); } catch { continue; }
    if (!attributes || typeof attributes !== "object" || Array.isArray(attributes)) continue;
    const serialized = JSON.stringify({ [row.id]: attributes });
    const encoded = new TextEncoder().encode(serialized).byteLength;
    if (size + encoded > GROUP_BUNDLE_LIMIT) break;
    bundle[row.id] = attributes;
    size += encoded;
  }
  if (Object.keys(bundle).length === 0) return {};
  return { [`${claimNamespace(env)}/group-attributes`]: bundle };
}

/**
 * Whether the consented OIDC `groups` scope may release directory group names
 * for this subject. Allowed by default unless a per-application policy row
 * explicitly sets `allow_group_attributes = 0` (or reading the policy fails).
 */
async function groupsScopeAllowed(env: Env, subject: string | undefined): Promise<boolean> {
  if (!subject) return true;
  try {
    const policy = await getClaimReleasePolicy(env, subject);
    return policy ? policy.allowGroupAttributes : true;
  } catch {
    return false;
  }
}

/**
 * Scope-gated claims: released only when the granted scopes include the
 * requesting scope.
 *
 * - "groups": the acting user's directory group names. Decoupled from the
 *   global ENABLE_ATTRIBUTE_CLAIMS custom-object-attribute gate; released by
 *   default when the scope was granted unless the per-application
 *   `allowGroupAttributes` policy explicitly denies it, capped to 100 groups.
 * - "phone": the phone number recorded by the phoneNumber plugin, released with
 *   its verification status per OIDC Core §5.4.
 */
export async function scopeClaimsForSubject(
  env: Env,
  userId: string | null | undefined,
  subject: string | undefined,
  scopes: string[] | undefined,
  user: { phoneNumber?: unknown; phoneNumberVerified?: unknown } | null | undefined,
): Promise<{ [claim: string]: unknown }> {
  if (!userId || !scopes || scopes.length === 0) return {};
  const claims: { [claim: string]: unknown } = {};
  if (scopes.includes("groups") && (await groupsScopeAllowed(env, subject))) {
    const result = await env.DB.prepare(
      `SELECT g.name
       FROM directory_group_members m
       JOIN directory_groups g ON g.id = m.group_id
       WHERE m.user_id = ?
       ORDER BY g.id ASC LIMIT 100`,
    ).bind(userId).all<{ name: string }>();
    const names = result.results.map((row) => row.name);
    if (names.length > 0) claims.groups = names;
  }
  if (scopes.includes("phone") && user) {
    if (typeof user.phoneNumber === "string" && user.phoneNumber.length > 0) {
      claims.phone_number = user.phoneNumber;
      claims.phone_number_verified = user.phoneNumberVerified === true;
    }
  }
  return claims;
}

/** The merged OIDC claim set for both the access-token and ID-token paths. */
export async function oidcClaimRelease(
  env: Env,
  sessionId: string | null | undefined,
  userId: string | null | undefined,
): Promise<Record<string, unknown>> {
  return await oidcClaimReleaseForSubject(env, sessionId, userId, undefined);
}

/** Subject-aware merged release: per-application policy over the flags. */
export async function oidcClaimReleaseForSubject(
  env: Env,
  sessionId: string | null | undefined,
  userId: string | null | undefined,
  subject: string | undefined,
): Promise<Record<string, unknown>> {
  if (!accountClaimsEnabled(env) && !attributeClaimsEnabled(env)) return {};
  return {
    ...(await activeAccountClaimForSubject(env, sessionId ?? null, subject)),
    ...(await accountAttributesClaimForSubject(env, sessionId ?? null, subject)),
    ...(await userAttributesClaimForSubject(env, userId, subject)),
    ...(await groupAttributesClaimForSubject(env, userId, subject)),
    ...(await entitlementClaimForSubject(env, userId, subject)),
  };
}

/**
 * SAML attribute release: every value is a simple string, per the SAML 2.0
 * attribute profile. Attributes are returned sorted by name so the canonical
 * assertion construction stays deterministic. Null custom attributes are
 * skipped, primitives are stringified.
 */
export interface SamlReleasedAttribute {
  name: string;
  value: string;
  /** Absent means the `uri` NameFormat. */
  nameFormat?: string;
}

/** SAML names use the full attribute URNs (NameFormat `uri`). */
export function samlAttributeNames(env: Env): {
  accountId: string;
  accountName: string;
  accountRole: string;
  attributePrefix: string;
} {
  const namespace = claimNamespace(env);
  return {
    accountId: `${namespace}/${ACTIVE_ACCOUNT_CLAIM_SUFFIX}-id`,
    accountName: `${namespace}/${ACTIVE_ACCOUNT_CLAIM_SUFFIX}-name`,
    accountRole: `${namespace}/${ACTIVE_ACCOUNT_CLAIM_SUFFIX}-role`,
    attributePrefix: `${namespace}/${ATTRIBUTES_CLAIM_SUFFIX}`,
  };
}

/**
 * Strip characters forbidden in XML 1.0 (C0 controls other than tab/LF/CR,
 * U+FFFE, U+FFFF, and unpaired UTF-16 surrogates) and normalize NEL/LS to LF.
 */
function sanitizeXml10(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += value[i]! + value[i + 1]!;
        i += 1;
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) continue;
    if (
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0xfffe ||
      code === 0xffff
    ) {
      continue;
    }
    if (code === 0x0085 || code === 0x2028) {
      out += "\n";
      continue;
    }
    out += value[i]!;
  }
  return out;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function attributeValue(attributes: Record<string, AttributeValue>, key: string): string | null {
  const value = attributes[key];
  if (value === null) return null;
  return sanitizeXml10(String(value));
}

export async function samlAttributeRelease(
  env: Env,
  sessionToken: string | null,
  sessionId: string | null,
  userId: string | null,
  subject?: string,
): Promise<SamlReleasedAttribute[]> {
  if (!accountClaimsEnabled(env) && !attributeClaimsEnabled(env)) return [];
  const names = samlAttributeNames(env);
  const attributes: SamlReleasedAttribute[] = [];
  const entitlementClaim = await entitlementClaimForSubject(env, userId, subject);
  if (Array.isArray(entitlementClaim.entitlements)) {
    for (const value of entitlementClaim.entitlements) {
      attributes.push({ name: "entitlements", value: sanitizeXml10(String(value)) });
    }
  }
  if (accountClaimsEnabled(env) && sessionToken && sessionId &&
      (await claimReleaseDecision(env, subject, "account"))) {
    const context = await getSessionAccountContext(env, sessionId);
    if (context) {
      attributes.push(
        { name: names.accountId, value: sanitizeXml10(context.account.id) },
        { name: names.accountName, value: sanitizeXml10(context.account.name) },
        { name: names.accountRole, value: sanitizeXml10(context.role) },
      );
      if (await claimReleaseDecision(env, subject, "accountAttributes")) {
        const accountAttributes = await getObjectAttributes(env, "account", context.account.id);
        for (const key of Object.keys(accountAttributes.attributes).sort()) {
          const value = attributeValue(accountAttributes.attributes, key);
          if (value !== null) {
            attributes.push({ name: `${names.attributePrefix}-account/${key}`, value });
          }
        }
      }
    }
  }
  if (attributeClaimsEnabled(env) && userId && (await claimReleaseDecision(env, subject, "attributes"))) {
    const userAttributes = await getObjectAttributes(env, "user", userId);
    const filtered = await userAttributesForSubject(env, subject, userAttributes.attributes);
    for (const key of Object.keys(filtered).sort()) {
      const value = attributeValue(filtered, key);
      if (value !== null) {
        attributes.push({ name: `${names.attributePrefix}/${key}`, value });
      }
    }
  }
  // Group attributes ride on the attribute claim: the acting user's own
  // groups, keyed by group id in the attribute name.
  if (attributeClaimsEnabled(env) && userId && (await claimReleaseDecision(env, subject, "groupAttributes"))) {
    const groupBundle = await groupAttributesClaimForSubject(env, userId, subject);
    const bundle = groupBundle[`${claimNamespace(env)}/group-attributes`];
    if (bundle && typeof bundle === "object") {
      for (const [groupId, groupAttributes] of Object.entries(bundle as Record<string, unknown>)) {
        if (!groupAttributes || typeof groupAttributes !== "object") continue;
        for (const key of Object.keys(groupAttributes).sort()) {
          const value = attributeValue(groupAttributes as Record<string, AttributeValue>, key);
          if (value !== null) {
            attributes.push({ name: `${names.attributePrefix}-group/${groupId}/${key}`, value });
          }
        }
      }
    }
  }
  return attributes.sort((left, right) => compareCodeUnits(left.name, right.name));
}

/**
 * JWT plugin payload release. The plugin replaces the payload wholesale, so
 * the built-in behavior (the entire user object) is preserved by spreading
 * `user` first; released claims are additive keys.
 */
export async function jwtPayloadRelease(
  env: Env,
  session: { user: { id: string } } & Record<string, unknown>,
): Promise<Record<string, unknown>> {
  if (!accountClaimsEnabled(env) && !attributeClaimsEnabled(env)) return { ...session.user };
  const sessionId = typeof (session as { session?: { id?: unknown } }).session?.id === "string"
    ? ((session as { session?: { id: string } }).session?.id ?? null)
    : null;
  return {
    ...session.user,
    ...(await oidcClaimRelease(env, sessionId, session.user?.id)),
  };
}
