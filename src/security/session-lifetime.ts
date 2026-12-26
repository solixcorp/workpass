import type { Env } from "../env";
import { opaqueLoginCookies } from "../auth/login-session";
import type { AuthInstance } from "../auth/config";
import { browserDigest, owesFactor, signedBrowserDigest } from "./browser-device";
import { showsDeviceRisk } from "./pre-auth-network-gate";
import { enforceAuthenticatedSessionGeoBinding } from "./session-geo-binding";
import { HOUR_MS, idleExpiry, sessionGrant, sessionIdleDeadlines } from "./session-policy";

type LoginSession = { token: string; userId: string; createdAt: Date; expiresAt: Date };
type LoginDevice = { trustedDeviceId?: string | null; visitorDigest?: string | null; reasons: string[] };

/** The signed browser id can only select a lifetime after authentication. Only the
 * verified provider match is ever supplied to evaluateAdaptiveMfaExemption. */
export async function applyLoginTrust(env: Env, request: Request, session: LoginSession, device: LoginDevice, federatedBrowser?: string, pending = false): Promise<boolean> {
  if (showsDeviceRisk(device.reasons.filter(reason => reason !== "missing_event")) || (device.visitorDigest && !device.trustedDeviceId)) return false;
  const browser = device.trustedDeviceId ? null : federatedBrowser
    ? await browserDigest(env, session.userId, federatedBrowser)
    : await signedBrowserDigest(env, session.userId, request);
  if (!device.trustedDeviceId && !browser) return false;
  const now = new Date();
  const trust = await env.DB.prepare(`SELECT id FROM trusted_devices
    WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? AND (id = ? OR browser_digest = ?)
    ORDER BY expires_at DESC LIMIT 1`).bind(session.userId, now.toISOString(), device.trustedDeviceId ?? null, browser)
    .first<{ id: string }>();
  if (!trust) return false;
  const read = env.DB.prepare('SELECT expiresAt, lifetimeTrustDeviceId FROM "session" WHERE token = ?').bind(session.token);
  const results = await env.DB.batch<{ expiresAt: string; lifetimeTrustDeviceId: string | null }>([
    env.DB.prepare(`UPDATE "session" SET lifetimeTrustDeviceId = ?1
      WHERE token = ?2 AND userId = ?3 AND impersonatedBy IS NULL AND lastUsedAt IS NOT NULL AND lifetimeTrustDeviceId IS NULL
        AND expiresAt > ?4 AND EXISTS (SELECT 1 FROM trusted_devices WHERE id = ?1 AND user_id = ?3 AND revoked_at IS NULL AND expires_at > ?4)`)
      .bind(trust.id, session.token, session.userId, now.toISOString()),
    ...(!pending ? [touchTrust(env, session.token, session.userId, now, trust.id)] : []),
    read,
  ]);
  const granted = results.at(-1)?.results[0];
  if (granted?.lifetimeTrustDeviceId !== trust.id) return false;
  session.expiresAt = new Date(granted.expiresAt);
  return true;
}

function touchTrust(env: Env, token: string, userId: string, now: Date, verifiedTrustId: string | null, browser: string | null = null) {
  const at = now.toISOString();
  return env.DB.prepare(`UPDATE trusted_devices SET last_seen_at = ?1,
    expires_at = ${idleExpiry("?1", "idle_ms", "absolute_expires_at")}
    WHERE user_id = ?2 AND revoked_at IS NULL AND expires_at > ?1 AND idle_ms IS NOT NULL AND last_seen_at <= ?3
      AND id = (SELECT lifetimeTrustDeviceId FROM "session" WHERE token = ?4 AND userId = ?2 AND expiresAt > ?1
        AND (lifetimeTrustDeviceId = ?5 OR (lastUsedAt = ?1 AND browserDigest = ?6))
        AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ?4 AND satisfied_at IS NULL))`)
    .bind(at, userId, new Date(now.getTime() - HOUR_MS).toISOString(), token, verifiedTrustId, browser);
}

/** Federation and smart card issue the same session policy and cookies as password sign-in. */
export async function externalLogin(env: Env, request: Request, userId: string, ipAddress: string, device: LoginDevice, federatedBrowser?: string, pending = false) {
  const auth = await (await import("../auth/config")).createAuth(env).$context;
  const user = await auth.internalAdapter.findUserById(userId);
  if (!user) return null;
  const createdAt = new Date();
  const session = await auth.internalAdapter.createSession(userId, true, {
    ipAddress, userAgent: (request.headers.get("user-agent") ?? "").slice(0, 512),
    ...sessionGrant(env, createdAt),
  }, true);
  if (!session) return null;
  try {
    await applyLoginTrust(env, request, session, device, federatedBrowser, pending);
    const cookies = await opaqueLoginCookies(env, { ...auth, newSession: { session, user } }, request.headers);
    return { session, cookies };
  } catch (error) {
    await auth.internalAdapter.deleteSession(session.token).catch(() => undefined);
    throw error;
  }
}

/** Better Auth issues a passkey cookie before the device decision is known. */
export async function persistLoginResponse(env: Env, auth: AuthInstance, request: Request, response: Response, token: string) {
  const context = await auth.$context;
  const issued = await context.internalAdapter.findSession(token);
  if (!issued) throw new Error("Session unavailable");
  const cookies = await opaqueLoginCookies(env, { ...context, newSession: issued }, request.headers);
  const headers = new Headers(response.headers);
  const { sessionToken, dontRememberToken } = context.authCookies;
  headers.delete("set-cookie");
  for (const cookie of response.headers.getSetCookie()) {
    if (!cookie.startsWith(`${sessionToken.name}=`) && !cookie.startsWith(`${dontRememberToken.name}=`)) headers.append("set-cookie", cookie);
  }
  for (const cookie of cookies.getSetCookie()) headers.append("set-cookie", cookie);
  const body = await response.clone().json<{ session?: { token?: string; expiresAt?: string } }>().catch(() => null);
  if (body?.session?.token === token) {
    body.session.expiresAt = issued.session.expiresAt.toISOString();
    headers.delete("content-length");
    return Response.json(body, { status: response.status, headers });
  }
  return new Response(response.body, { status: response.status, headers });
}

type ActingSession = { user: { id: string }; session: LoginSession & { impersonatedBy?: string | null } };

/** Server-side activity is opt-in. Polls, renewal timers and token refreshes never call this. */
export async function useSession(env: Env, request: Request, acting: ActingSession): Promise<Response | null> {
  const network = await enforceAuthenticatedSessionGeoBinding(env, request, acting);
  if (network) return network;
  const { session, user } = acting;
  const now = new Date();
  const unauthorized = () => Response.json({ error: "Unauthorized" }, { status: 401, headers: { "Cache-Control": "no-store" } });
  if (session.expiresAt <= now) return unauthorized();
  if (session.impersonatedBy) return null;
  const at = now.toISOString();
  const cutoff = new Date(now.getTime() - HOUR_MS).toISOString();
  const read = env.DB.prepare('SELECT expiresAt, lastUsedAt, lifetimeTrustDeviceId FROM "session" WHERE token = ? AND userId = ?')
    .bind(session.token, user.id);
  const row = await read.first<{ expiresAt: string | number; lastUsedAt: string | null; lifetimeTrustDeviceId: string | null }>();
  if (!row || new Date(row.expiresAt) <= now) return unauthorized();
  if (!row.lastUsedAt || row.lastUsedAt > cutoff || await owesFactor(env, user.id, session.token, request)) return null;
  const browser = row.lifetimeTrustDeviceId ? await signedBrowserDigest(env, user.id, request) : null;
  const { fallback, effective } = sessionIdleDeadlines("?1", "?1");
  const [updated] = await env.DB.batch([
    env.DB.prepare(`UPDATE "session" SET lastUsedAt = ?1, updatedAt = ?1, untrustedExpiresAt = ${fallback}, expiresAt = ${effective}
      WHERE token = ?2 AND userId = ?3 AND impersonatedBy IS NULL AND lastUsedAt <= ?4 AND expiresAt > ?1
      AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ?2 AND satisfied_at IS NULL)`)
      .bind(at, session.token, user.id, cutoff),
    ...(browser ? [touchTrust(env, session.token, user.id, now, null, browser)] : []),
  ]);
  if (!updated.meta.changes) {
    const expiry = await read.first<string | number>("expiresAt");
    if (expiry === null || new Date(expiry) <= now) return unauthorized();
  }
  return null;
}
