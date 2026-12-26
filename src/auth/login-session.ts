import { createAuthMiddleware, getSessionFromCtx } from "better-auth/api";
import { expireCookie, setSessionCookie, splitSetCookieHeader } from "better-auth/cookies";
import type { AuthContext, BetterAuthOptions } from "better-auth";
import type { Env } from "../env";
import { hasPrivilegedMfaRole } from "../security/pre-auth-network-gate";
import { administratorReauthRequired } from "../security/session-policy";

export const PASSKEY_LOGIN_PATH = "/passkey/verify-authentication";
export const PASSKEY_CHALLENGE_COOKIE = "better-auth-passkey";

export function keepSignedInAllowed(env: Env): boolean {
  return env.LOGIN_ALLOW_KEEP_SIGNED_IN !== "off";
}

/** Record the browser's account-memory choice in the sign-in audit. */
export function rememberLogin(env: Env, value: unknown): boolean {
  return value === true && keepSignedInAllowed(env);
}

export function isPlaintextLogin(path: string | undefined): boolean {
  return path === "/sign-in/email" || path === "/sign-in/username";
}

export function isSessionRotation(path: string | undefined): boolean {
  return path === "/change-password" || path?.startsWith("/two-factor/") === true;
}

export type RotationDeadline = {
  userId: string;
  trustedDeviceId: string | null;
  lifetimeTrustDeviceId: string | null;
  untrustedExpiresAt: string | null;
  appSession: number | null;
  lastUsedAt: string | null;
  idleMs: number | null;
  absoluteExpiresAt: string | null;
  trustedIdleMs: number | null;
  trustedAbsoluteExpiresAt: string | null;
};

/** The latest this token can be used, even if idle expiry moves. */
export async function sessionAbsoluteDeadline(env: Env, token: string): Promise<Date> {
  const row = await env.DB.prepare(`SELECT s.expiresAt, s.absoluteExpiresAt, s.trustedAbsoluteExpiresAt, s.appSession,
    coalesce(t.absolute_expires_at, t.expires_at) AS deviceCap
    FROM "session" s LEFT JOIN trusted_devices t ON t.id = s.lifetimeTrustDeviceId AND t.user_id = s.userId
      AND t.revoked_at IS NULL AND t.expires_at > ? WHERE s.token = ?`).bind(new Date().toISOString(), token).first<{
    expiresAt: string | number; absoluteExpiresAt: string | null; trustedAbsoluteExpiresAt: string | null;
    appSession: number | null; deviceCap: string | null;
  }>();
  if (!row || new Date(row.expiresAt).getTime() <= Date.now()) return new Date(0);
  if (!row.absoluteExpiresAt) return new Date(row.expiresAt);
  const trusted = Date.parse(row.trustedAbsoluteExpiresAt ?? "");
  const enhanced = row.appSession ? trusted : row.deviceCap ? Math.min(trusted, Date.parse(row.deviceCap)) : 0;
  return new Date(Math.max(Date.parse(row.absoluteExpiresAt), enhanced || 0));
}

export function opaqueLoginCookies<Options extends BetterAuthOptions>(env: Env, context: AuthContext<Options>, headers: Headers) {
  const writeCookies = createAuthMiddleware(async (ctx) => {
    await writeLoginSessionCookies(env, ctx);
    return ctx.responseHeaders;
  });
  const input = { context, headers };
  return writeCookies(input);
}

type CookieContext = Parameters<typeof setSessionCookie>[0] & { context: { responseHeaders?: Headers } };

async function writeLoginSessionCookies(env: Env, ctx: CookieContext) {
  if (!ctx.context.newSession) return;

  // Replace Better Auth's default session headers while retaining other cookies, including device trust.
  const headers = ctx.context.responseHeaders;
  if (headers) {
    const { sessionToken, sessionData, dontRememberToken } = ctx.context.authCookies;
    const cookies = headers.getSetCookie?.() ?? splitSetCookieHeader(headers.get("set-cookie") ?? "");
    const names = [sessionToken.name, sessionData.name, dontRememberToken.name];
    headers.delete("set-cookie");
    for (const cookie of cookies) {
      if (!names.some((name) => cookie.startsWith(`${name}=`) || cookie.startsWith(`${name}.`))) {
        headers.append("set-cookie", cookie);
      }
    }
  }

  const issued = ctx.context.newSession;
  const deadline = await sessionAbsoluteDeadline(env, issued.session.token);
  const maxAge = Math.max(0, Math.floor((deadline.getTime() - Date.now()) / 1_000));
  const { authCookies } = ctx.context;
  const marker = authCookies.dontRememberToken;
  const persistent = { ...ctx, context: { ...ctx.context, authCookies: {
    ...authCookies, dontRememberToken: { ...marker, attributes: { ...marker.attributes, maxAge } },
  } } };
  await setSessionCookie(persistent, issued, true, { maxAge });
}

export function loginSessionPlugin(env: Env) {
  return {
    id: "workpass-login-session",
    hooks: {
      before: [{
        matcher: (ctx: { path?: string; request?: Request }) => !!ctx.request && ctx.path?.startsWith("/admin/") === true,
        handler: createAuthMiddleware(async (ctx) => {
          const actor = await getSessionFromCtx(ctx);
          if (!actor) return;
          if (ctx.path === "/admin/stop-impersonating" && (actor.session as { impersonatedBy?: string }).impersonatedBy) {
            const cookie = ctx.context.createAuthCookie("admin_session");
            const signed = await ctx.getSignedCookie(cookie.name, ctx.context.secret);
            const token = signed && signed.split(":", 1)[0];
            const original = token && await ctx.context.internalAdapter.findSession(token);
            if (original && original.session.expiresAt.getTime() <= Date.now()) {
              return Response.json({ error: "Unauthorized" }, { status: 401 });
            }
            return;
          }
          if (hasPrivilegedMfaRole((actor.user as { role?: string }).role)) return administratorReauthRequired(actor.session) ?? undefined;
        }),
      }, {
        matcher: (ctx: { path?: string }) => isSessionRotation(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          // change-password deletes the old row before creating its replacement.
          const token = await ctx.getSignedCookie(ctx.context.authCookies.sessionToken.name, ctx.context.secret);
          if (!token) return;
          const prior = await env.DB.prepare(`SELECT userId, trustedDeviceId, lifetimeTrustDeviceId, untrustedExpiresAt, appSession,
            lastUsedAt, idleMs, absoluteExpiresAt, trustedIdleMs, trustedAbsoluteExpiresAt FROM "session" WHERE token = ?`)
            .bind(token).first<RotationDeadline>();
          if (prior) return { context: { rotationDeadline: prior } };
        }),
      }, {
        matcher: (ctx: { path?: string }) => isPlaintextLogin(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          if (!ctx.body || typeof ctx.body !== "object" || Array.isArray(ctx.body)) return;
          const body = { ...ctx.body, rememberMe: false };
          const marker = ctx.context.createAuthCookie("trust_device").name;
          const headers = ctx.headers ?? ctx.request?.headers;
          const presented = headers?.get("cookie")?.split(";").map(value => value.trim());
          if (!presented?.some(value => value.startsWith(`${marker}=`))) return { context: { body } };
          const field = ctx.path === "/sign-in/email" ? "email" : "username";
          const name = (ctx.body as Record<string, unknown>)[field];
          if (typeof name !== "string") return { context: { body } };
          const account = await env.DB.prepare(`SELECT role FROM "user" WHERE lower(${field}) = lower(?) LIMIT 1`)
            .bind(name).first<{ role: string | null }>();
          if (!hasPrivilegedMfaRole(account?.role)) return { context: { body } };
          // Better Auth also has a legacy MFA-skip cookie on the development
          // password route. Administrators still have to answer the factor.
          return { context: { body, headers: new Headers({ cookie: presented.filter(value => !value.startsWith(`${marker}=`)).join("; ") }) } };
        }),
      }],
      after: [{
        matcher: (ctx: { path?: string }) => ctx.path === PASSKEY_LOGIN_PATH || ctx.path === "/admin/stop-impersonating" ||
          ctx.path === "/admin/impersonate-user" || isSessionRotation(ctx.path) || isPlaintextLogin(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          const issued = ctx.context.newSession?.session;
          if (!issued) return;
          await writeLoginSessionCookies(env, ctx);
        }),
      }, {
        matcher: (ctx: { path?: string }) => ctx.path === "/sign-out",
        handler: createAuthMiddleware(async (ctx) => {
          const cookie = ctx.context.createAuthCookie(PASSKEY_CHALLENGE_COOKIE);
          if (ctx.getCookie(cookie.name)) expireCookie(ctx, cookie);
        }),
      }],
    },
  };
}
