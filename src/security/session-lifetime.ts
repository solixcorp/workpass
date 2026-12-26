import type { Env } from "../env";
import { opaqueLoginCookies, shortSessionExpiry, trustedSessionExpiry } from "../auth/login-session";
import type { AuthInstance } from "../auth/config";
import { browserDigest, signedBrowserDigest } from "./browser-device";
import { showsDeviceRisk } from "./pre-auth-network-gate";

type LoginSession = { token: string; userId: string; createdAt: Date; expiresAt: Date };
type LoginDevice = { trustedDeviceId?: string | null; visitorDigest?: string | null; reasons: string[] };

/** The signed browser id can only select a lifetime after authentication. Only the
 * verified provider match is ever supplied to evaluateAdaptiveMfaExemption. */
export async function applyLoginTrust(env: Env, request: Request, session: LoginSession, device: LoginDevice, federatedBrowser?: string): Promise<boolean> {
  if (showsDeviceRisk(device.reasons.filter(reason => reason !== "missing_event")) || (device.visitorDigest && !device.trustedDeviceId)) return false;
  const browser = device.trustedDeviceId ? null : federatedBrowser
    ? await browserDigest(env, session.userId, federatedBrowser)
    : await signedBrowserDigest(env, session.userId, request);
  if (!device.trustedDeviceId && !browser) return false;
  const now = new Date().toISOString();
  const trust = await env.DB.prepare(`SELECT id, expires_at FROM trusted_devices
    WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? AND (id = ? OR browser_digest = ?)
    ORDER BY expires_at DESC LIMIT 1`).bind(session.userId, now, device.trustedDeviceId ?? null, browser)
    .first<{ id: string; expires_at: string }>();
  if (!trust) return false;
  const expiresAt = new Date(Math.min(Date.parse(trust.expires_at), trustedSessionExpiry(env, session.createdAt).getTime()));
  // Near trust expiry the untrusted session may already last longer. In that
  // case it needs neither a trust dependency nor a shorter deadline.
  if (!(expiresAt.getTime() > session.expiresAt.getTime())) return false;
  const granted = await env.DB.prepare(`UPDATE "session" SET trustedDeviceId = ?, untrustedExpiresAt = expiresAt, expiresAt = ?
    WHERE token = ? AND userId = ? AND impersonatedBy IS NULL AND trustedDeviceId IS NULL
      AND EXISTS (SELECT 1 FROM trusted_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at >= ?)`)
    .bind(trust.id, expiresAt.toISOString(), session.token, session.userId, trust.id, session.userId, expiresAt.toISOString()).run();
  if (!granted.meta.changes) return false;
  session.expiresAt = expiresAt;
  return true;
}

/** Federation and smart card use the same fixed deadline and signed pair of cookies as password login. */
export async function externalLogin(env: Env, request: Request, userId: string, ipAddress: string, device: LoginDevice, federatedBrowser?: string) {
  const auth = await (await import("../auth/config")).createAuth(env).$context;
  const user = await auth.internalAdapter.findUserById(userId);
  if (!user) return null;
  const createdAt = new Date();
  const session = await auth.internalAdapter.createSession(userId, true, {
    ipAddress, userAgent: (request.headers.get("user-agent") ?? "").slice(0, 512),
    createdAt, expiresAt: shortSessionExpiry(env, createdAt),
  }, true);
  if (!session) return null;
  try {
    const trusted = await applyLoginTrust(env, request, session, device, federatedBrowser);
    const cookies = await opaqueLoginCookies({ ...auth, newSession: { session, user } }, request.headers, trusted);
    return { session, cookies };
  } catch (error) {
    await auth.internalAdapter.deleteSession(session.token).catch(() => undefined);
    throw error;
  }
}

/** Better Auth issues a passkey cookie before the device decision is known. */
export async function persistLoginResponse(auth: AuthInstance, request: Request, response: Response, token: string) {
  const context = await auth.$context;
  const issued = await context.internalAdapter.findSession(token);
  if (!issued) throw new Error("Session unavailable");
  const cookies = await opaqueLoginCookies({ ...context, newSession: issued }, request.headers, true);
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
