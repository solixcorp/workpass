import { createAuthMiddleware } from "better-auth/api";
import { expireCookie, setSessionCookie, splitSetCookieHeader } from "better-auth/cookies";
import type { AuthContext, BetterAuthOptions } from "better-auth";
import type { Env } from "../env";
import { deviceDetails } from "../users/device";
import { hasPrivilegedMfaRole } from "../security/pre-auth-network-gate";

export const PASSKEY_LOGIN_PATH = "/passkey/verify-authentication";
export const PASSKEY_CHALLENGE_COOKIE = "better-auth-passkey";
const HOUR_MS = 3_600_000;

export function trustedSessionDays(env: Env): number {
  const days = Number(env.SESSION_TRUSTED_DAYS);
  return [7, 14, 30, 90].includes(days) ? days : 30;
}

export function trustedSessionExpiry(env: Env, granted: Date): Date {
  return new Date(granted.getTime() + trustedSessionDays(env) * 24 * HOUR_MS);
}

export function appSessionExpiry(env: Env, createdAt: Date): Date {
  const days = Number(env.SESSION_APP_DAYS);
  return new Date(createdAt.getTime() + ([1, 7, 10, 14, 30].includes(days) ? days : 10) * 24 * HOUR_MS);
}

export function keepSignedInAllowed(env: Env): boolean {
  return env.LOGIN_ALLOW_KEEP_SIGNED_IN !== "off";
}

/** Record the browser's account-memory choice in the sign-in audit. */
export function rememberLogin(env: Env, value: unknown): boolean {
  return value === true && keepSignedInAllowed(env);
}

export function shortSessionExpiry(env: Env, createdAt: Date): Date {
  const hours = Number(env.SESSION_LIFETIME_HOURS);
  return new Date(createdAt.getTime() + ([8, 24, 72, 168].includes(hours) ? hours : 24) * HOUR_MS);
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
  untrustedExpiresAt: string | null;
  appSession: number | null;
};

export function opaqueLoginCookies<Options extends BetterAuthOptions>(context: AuthContext<Options>, headers: Headers, persist = false) {
  const writeCookies = createAuthMiddleware(async (ctx) => {
    await writeLoginSessionCookies(ctx, persist);
    return ctx.responseHeaders;
  });
  const input = { context, headers };
  return writeCookies(input);
}

type CookieContext = Parameters<typeof setSessionCookie>[0] & { context: { responseHeaders?: Headers } };

async function writeLoginSessionCookies(ctx: CookieContext, persist: boolean) {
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
  const agent = ctx.headers?.get("user-agent") ?? ctx.request?.headers.get("user-agent");
  if (persist || deviceDetails(agent).kind !== "computer") {
    // iOS can discard session cookies when it evicts Safari. Rotation keeps the original deadline.
    const maxAge = Math.max(0, Math.floor((issued.session.expiresAt.getTime() - Date.now()) / 1_000));
    const { authCookies } = ctx.context;
    const marker = authCookies.dontRememberToken;
    const persistent = { ...ctx, context: { ...ctx.context, authCookies: {
      ...authCookies, dontRememberToken: { ...marker, attributes: { ...marker.attributes, maxAge } },
    } } };
    await setSessionCookie(persistent, issued, true, { maxAge });
    return;
  }
  await setSessionCookie(ctx, issued, true);
}

export function loginSessionPlugin(env: Env) {
  return {
    id: "workpass-login-session",
    hooks: {
      before: [{
        matcher: (ctx: { path?: string }) => isSessionRotation(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          // change-password deletes the old row before creating its replacement.
          const token = await ctx.getSignedCookie(ctx.context.authCookies.sessionToken.name, ctx.context.secret);
          if (!token) return;
          const prior = await env.DB.prepare('SELECT userId, trustedDeviceId, untrustedExpiresAt, appSession FROM "session" WHERE token = ?')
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
        matcher: (ctx: { path?: string }) => ctx.path === PASSKEY_LOGIN_PATH || ctx.path === "/admin/stop-impersonating" || isSessionRotation(ctx.path) || isPlaintextLogin(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          const issued = ctx.context.newSession?.session;
          if (!issued) return;
          if (isSessionRotation(ctx.path) || ctx.path === "/admin/stop-impersonating") {
            const current = await env.DB.prepare('SELECT expiresAt, trustedDeviceId, appSession FROM "session" WHERE token = ?')
              .bind(issued.token).first<{ expiresAt: string; trustedDeviceId: string | null; appSession: number | null }>();
            if (!current) return;
            issued.expiresAt = new Date(current.expiresAt);
            await writeLoginSessionCookies(ctx, !!(current.trustedDeviceId || current.appSession));
            return;
          }
          await writeLoginSessionCookies(ctx, false);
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
