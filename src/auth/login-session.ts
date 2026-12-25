import { createAuthMiddleware } from "better-auth/api";
import { expireCookie, setSessionCookie, splitSetCookieHeader } from "better-auth/cookies";
import type { AuthContext, BetterAuthOptions } from "better-auth";
import type { Env } from "../env";
import { deviceDetails } from "../users/device";

export const PASSKEY_LOGIN_PATH = "/passkey/verify-authentication";
export const PASSKEY_CHALLENGE_COOKIE = "better-auth-passkey";
const SHORT_SESSION_MS = 24 * 60 * 60 * 1_000;

export function keepSignedInAllowed(env: Env): boolean {
  return env.LOGIN_ALLOW_KEEP_SIGNED_IN !== "off";
}

export function rememberLogin(env: Env, value: unknown): boolean {
  return value === true && keepSignedInAllowed(env);
}

export function shortSessionExpiry(createdAt: Date): Date {
  return new Date(createdAt.getTime() + SHORT_SESSION_MS);
}

// The deadline is also identifiable in D1 if a client loses the companion
// cookie. Session rotations preserve this pair of timestamps.
export function isShortSession(session: { createdAt: Date; expiresAt: Date }): boolean {
  return session.expiresAt.getTime() === shortSessionExpiry(session.createdAt).getTime();
}

export function isPlaintextLogin(path: string | undefined): boolean {
  return path === "/sign-in/email" || path === "/sign-in/username";
}

export function isSessionRotation(path: string | undefined): boolean {
  return path === "/change-password" || path?.startsWith("/two-factor/") === true;
}

export function opaqueLoginCookies<Options extends BetterAuthOptions>(context: AuthContext<Options>, headers: Headers, dontRememberMe: boolean) {
  const writeCookies = createAuthMiddleware(async (ctx) => {
    await writeLoginSessionCookies(ctx, dontRememberMe);
    return ctx.responseHeaders;
  });
  const input = { context, headers };
  return writeCookies(input);
}

type CookieContext = Parameters<typeof setSessionCookie>[0] & { context: { responseHeaders?: Headers } };

async function writeLoginSessionCookies(ctx: CookieContext, dontRememberMe: boolean) {
  if (!ctx.context.newSession) return;

  // The passkey plugin has already written its default cookies. Replace
  // those headers before Better Auth writes the cookies for this choice.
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
  if (dontRememberMe && isShortSession(issued.session) && deviceDetails(agent).kind !== "computer") {
    // iOS can discard session cookies when it evicts Safari. Rotation keeps the original deadline.
    const maxAge = Math.max(0, Math.floor((issued.session.expiresAt.getTime() - Date.now()) / 1_000));
    const { authCookies } = ctx.context;
    const marker = authCookies.dontRememberToken;
    const mobile = { ...ctx, context: { ...ctx.context, authCookies: {
      ...authCookies, dontRememberToken: { ...marker, attributes: { ...marker.attributes, maxAge } },
    } } };
    await setSessionCookie(mobile, issued, true, { maxAge });
    return;
  }
  await setSessionCookie(ctx, issued, dontRememberMe);
}

export function loginSessionPlugin(env: Env, passkeyRememberMe: boolean) {
  return {
    id: "workpass-login-session",
    hooks: {
      before: [{
        matcher: (ctx: { path?: string }) => isPlaintextLogin(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          if (!ctx.body || typeof ctx.body !== "object" || Array.isArray(ctx.body)) return;
          return { context: { body: { ...ctx.body, rememberMe: rememberLogin(env, ctx.body.rememberMe) } } };
        }),
      }],
      after: [{
        matcher: (ctx: { path?: string }) => ctx.path === PASSKEY_LOGIN_PATH,
        handler: createAuthMiddleware((ctx) => writeLoginSessionCookies(ctx, !passkeyRememberMe)),
      }, {
        matcher: (ctx: { path?: string }) => isSessionRotation(ctx.path) || isPlaintextLogin(ctx.path),
        handler: createAuthMiddleware(async (ctx) => {
          const issued = ctx.context.newSession?.session;
          // Better Auth removes dont_remember when a user trusts a device
          // during a plaintext 2FA continuation. Keep the session preference
          // while retaining the trusted-device cookie.
          if (issued && isShortSession(issued)) await writeLoginSessionCookies(ctx, true);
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
