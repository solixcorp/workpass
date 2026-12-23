import type { Env } from "../env";
import { getStepUpChallenge } from "./step-up";
import { getSessionMfaProof } from "../mfa/second-factor";

/**
 * Checks every federation issuance point (SAML, WS-Federation, SWA) and the
 * administrator gate share, so they cannot drift apart.
 *
 * Better Auth reads `banned` only when it creates a session. The ban triggers
 * end existing sessions, but a surface that hands out an assertion must not
 * depend on that alone: it re-reads the account state on every issuance.
 */

interface IssuingSession {
  user: { id: string };
  session?: { token?: unknown } | null;
}

/** The account exists and is not deactivated (SCIM, admin ban or lockdown). */
export async function userIsActive(env: Env, userId: string): Promise<boolean> {
  if (!userId) return false;
  const row = await env.DB.prepare('SELECT COALESCE(banned, 0) AS banned FROM "user" WHERE id = ? LIMIT 1')
    .bind(userId).first<{ banned: number | boolean }>();
  return row !== null && Number(row.banned) === 0;
}

/**
 * Whether the acting session may receive an SSO result. Mirrors the OIDC
 * step-up gate (src/security/risk-auth-middleware.ts): a session-bound proof
 * other than the passkey sign-in itself answers the challenge; otherwise a
 * pending or expired challenge withholds issuance until the second factor is
 * verified. Unreadable state fails closed.
 */
export async function issuanceAllowed(env: Env, session: IssuingSession): Promise<boolean> {
  try {
    if (!(await userIsActive(env, session.user.id))) return false;
    const token = session.session?.token;
    if (typeof token !== "string" || token.length === 0 || token.length > 512) return false;
    const proof = await getSessionMfaProof(env, token);
    if (proof?.userId === session.user.id && proof.methods.some((method) => method !== "passkey")) return true;
    const challenge = await getStepUpChallenge(env, token);
    return challenge.state !== "pending" && challenge.state !== "expired";
  } catch {
    return false;
  }
}
