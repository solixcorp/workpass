/**
 * The oauthProvider extension that contributes released claims to access
 * tokens, ID tokens, and the UserInfo response. The provider passes the
 * session id (`sid`) for session-backed grants; the release helpers fail
 * closed on the operator flags, so this extension is registered always.
 *
 * The requesting client narrows the release through its claim-release policy
 * on `oidc:<clientId>` (an AND with the global flags; no row keeps the
 * flag-only default).
 */

import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import { APIError } from "better-auth/api";
import type { Env } from "../env";
import { executeInlineHooks } from "../hooks/inline-hooks";
import { oidcClaimRelease, oidcClaimReleaseForSubject, scopeClaimsForSubject } from "./protocol-claims";

function clientSubject(client: { clientId?: unknown } | undefined | null): string | undefined {
  const clientId = client?.clientId;
  return typeof clientId === "string" && clientId.length > 0 ? `oidc:${clientId}` : undefined;
}

/** Subject-aware release for one (session, user) pair. */
async function releaseFor(
  env: Env,
  sessionId: string | null | undefined,
  user: { id?: string; phoneNumber?: unknown; phoneNumberVerified?: unknown } | null | undefined,
  subject: string | undefined,
  scopes: string[] | undefined,
): Promise<Record<string, unknown>> {
  const userId = user?.id ?? null;
  const base = subject
    ? await oidcClaimReleaseForSubject(env, sessionId, userId, subject).catch(() =>
        // Never retry without the subject: that would bypass its release policy.
        ({}),
      )
    : await oidcClaimRelease(env, sessionId, userId).catch(() => ({}));
  // Scope-gated claims (phone, groups) ride on top of the released base; they
  // never throw (a query failure leaves the claim absent).
  const scoped = await scopeClaimsForSubject(env, userId, subject, scopes, user).catch(() => ({}));
  if (!userId) return { ...base, ...scoped };
  const hook = await executeInlineHooks(env, "token.pre_issue", {
    userId,
    sessionId: sessionId ?? null,
    subject: subject ?? null,
    scopes: scopes ?? [],
  }).catch((error: unknown) => {
    if (error instanceof Error && /no such table: inline_hooks\b/i.test(error.message)) return null;
    throw error;
  });
  if (hook && !hook.allowed) {
    throw new APIError("FORBIDDEN", { error: "access_denied", error_description: "Token issuance denied by inline hook" });
  }
  return { ...hook?.addedClaims, ...base, ...scoped };
}

export function claimReleaseExtension(env: Env): OAuthProviderExtension {
  return {
    claims: {
      accessToken: async ({ sessionId, user, client, scopes }) =>
        await releaseFor(env, sessionId, user, clientSubject(client), scopes),
      idToken: async ({ sessionId, user, client, scopes }) =>
        await releaseFor(env, sessionId, user, clientSubject(client), scopes),
      userInfo: async ({ user, client, scopes, jwt }) => {
        const sid = typeof (jwt as { sid?: unknown } | undefined)?.sid === "string"
          ? (jwt as { sid: string }).sid
          : null;
        return await releaseFor(env, sid, user, clientSubject(client), scopes);
      },
    },
  };
}
