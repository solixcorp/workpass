/**
 * Second-factor policy: which methods the administrator allows, who must use
 * a second factor, and the passkey switch. Values come from admin settings
 * (overlaid on the environment by src/settings/store.ts), so everything here
 * reads plain env fields.
 */

import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import { loadAppAccessPolicy } from "../access/policies";
import { workpassClientId } from "../auth/workpass";
import { hasPrivilegedMfaRole } from "../security/pre-auth-network-gate";

export type MfaMethod = "totp" | "otp" | "hotp" | "duo";
export type MfaRequirement = "off" | "admins" | "everyone";

export interface MfaPolicy {
  require: MfaRequirement;
  allow: Record<MfaMethod, boolean>;
}

const on = (value: string | undefined) => value !== "off";

export function mfaPolicy(env: Env): MfaPolicy {
  const require = env.MFA_REQUIRE === "admins" || env.MFA_REQUIRE === "everyone" ? env.MFA_REQUIRE : "off";
  return {
    require,
    allow: {
      totp: on(env.MFA_ALLOW_TOTP),
      otp: on(env.MFA_ALLOW_OTP),
      hotp: on(env.MFA_ALLOW_HOTP),
      duo: on(env.MFA_ALLOW_DUO),
    },
  };
}

export function passkeyAllowed(env: Env): boolean {
  return on(env.LOGIN_ALLOW_PASSKEY);
}

/** Must this account use a second factor under the current policy? Delegated administrators are administrators here. */
export function userMustUseMfa(env: Env, user: { role?: unknown }): boolean {
  const { require } = mfaPolicy(env);
  if (require === "everyone") return true;
  return require === "admins" && hasPrivilegedMfaRole(user.role);
}

export async function userMustUseMfaById(env: Env, userId: string): Promise<boolean> {
  const row = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1')
    .bind(userId).first<{ role: string | null }>().catch(() => null);
  return row ? userMustUseMfa(env, row) : false;
}

const TOTP_PATHS = new Set([
  "/api/auth/two-factor/get-totp-uri",
  "/api/auth/two-factor/verify-totp",
]);

/**
 * Policy gate in front of the Better Auth two-factor and passkey endpoints.
 * Returns a rejection response, or null to continue. Method switches and the
 * "cannot turn it off while required" rule live here so the browser cannot
 * route around the screens the server defines.
 */
export async function enforceMfaPolicy(
  request: Request,
  env: Env,
  session: { user: { id: string; role?: unknown }; session?: { token?: unknown } | null } | null,
): Promise<Response | null> {
  if (request.method !== "POST") return null;
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  const policy = mfaPolicy(env);
  const deny = (message: string) => Response.json({ error: message }, { status: 403 });

  if (path.startsWith("/api/auth/passkey/") && !passkeyAllowed(env)) {
    return deny("패스키는 사용할 수 없습니다.");
  }
  if (TOTP_PATHS.has(path) && !policy.allow.totp) return deny("인증 앱은 사용할 수 없습니다.");
  if ((path === "/api/auth/two-factor/verify-otp" || path === "/api/auth/two-factor/send-otp") && !policy.allow.otp) {
    return deny("일회용 코드는 사용할 수 없습니다.");
  }
  if (path === "/api/auth/two-factor/enable") {
    if (session && !(await (await import("./second-factor")).mayEnrollFactor(env, session))) {
      return deny("Additional verification is required before adding a factor.");
    }
    let method = "totp";
    try {
      const body = await request.clone().json() as { method?: unknown };
      if (body?.method === "otp") method = "otp";
    } catch {
      // Default method applies.
    }
    if (method === "totp" && !policy.allow.totp) return deny("인증 앱은 사용할 수 없습니다.");
    if (method === "otp") return deny("Use OTP enrollment verification to enable one-time codes.");
  }
  if (path === "/api/auth/two-factor/disable" && session && userMustUseMfa(env, session.user)) {
    return deny("2차 인증이 필수라서 끌 수 없습니다.");
  }
  if (session && FACTOR_MATERIAL_PATHS.has(path)) {
    // OPAQUE accounts have no server-side password, so Better Auth skips its
    // own password check on these: the reverification is the only gate.
    if (path === "/api/auth/two-factor/get-totp-uri") {
      const factor = await env.DB.prepare('SELECT verified FROM "twoFactor" WHERE "userId" = ? LIMIT 1')
        .bind(session.user.id).first<{ verified: number | boolean | null }>().catch((error) => {
          reportRequestFailure(error, "mfa_state_unavailable");
          return undefined;
        });
      if (factor === undefined) return Response.json({ error: "Factor state could not be checked" }, { status: 503 });
      // A confirmed authenticator's key is never shown again: anyone who could
      // read it could answer every later challenge.
      if (factor && factor.verified !== 0 && factor.verified !== false) {
        return deny("등록을 마친 인증 앱의 키는 다시 볼 수 없어요.");
      }
    }
    if (!(await (await import("./second-factor")).mayEnrollFactor(env, session))) {
      return Response.json({ error: "추가 인증이 필요해요.", code: "verification_required" }, { status: 403 });
    }
  }
  return null;
}

/** Endpoints that hand out or remove factor material; they need the same reverification as adding a factor. */
const FACTOR_MATERIAL_PATHS = new Set([
  "/api/auth/two-factor/get-totp-uri",
  "/api/auth/two-factor/generate-backup-codes",
  "/api/auth/two-factor/disable",
]);

/**
 * Must this user pass a second factor to sign in to WorkPass itself? True for
 * the global requirement or when the WorkPass app policy asks for MFA. Users
 * with no factor yet are not blocked here: they need a session to enroll.
 */
export async function workpassMfaRequired(env: Env, user: { role?: unknown }): Promise<boolean> {
  if (userMustUseMfa(env, user)) return true;
  const policy = await loadAppAccessPolicy(env, `oidc:${await workpassClientId(env)}`).catch(() => null);
  return policy?.requireMfa === true;
}

/** What makes a second factor compulsory for an account, in the order an administrator would look for it. */
export type MfaRequiredBy = "everyone" | "admins" | "app_policy";

/** Which rule requires it; null when none does. The same decision as `workpassMfaRequired`, with its reason. */
export async function mfaRequiredBy(env: Env, user: { role?: unknown }): Promise<MfaRequiredBy | null> {
  if (!await workpassMfaRequired(env, user)) return null;
  if (!userMustUseMfa(env, user)) return "app_policy";
  return mfaPolicy(env).require === "everyone" ? "everyone" : "admins";
}

/**
 * Factors the person set up themselves, out of the usable ones. Duo is
 * excluded: it is listed whenever the deployment has it configured, which says
 * nothing about this account.
 */
export function heldSecondFactors(usable: string[]): string[] {
  return usable.filter((method) => method !== "duo_push");
}

/**
 * Ask for a second factor at sign-in when the account can complete one and
 * either policy requires it or the person enrolled one of their own. Someone
 * who added an authenticator expects it to be asked for, whatever the
 * administrator's default; otherwise the password alone would still open the
 * account.
 */
export async function loginRequiresSecondFactor(env: Env, userId: string): Promise<boolean> {
  const row = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1')
    .bind(userId).first<{ role: string | null }>().catch(() => null);
  if (!row) return false;
  const { usableSecondFactors } = await import("../security/step-up");
  const usable = await usableSecondFactors(env, userId);
  if (usable.length === 0) return false;
  return heldSecondFactors(usable).length > 0 || await workpassMfaRequired(env, row);
}

/** Why a second factor is owed: an administrator requires it, or the person turned it on. It words the screen and decides nothing. */
export type OwedFactorReason = "mfa_required" | "mfa_enrolled";

/** An administrator always owes one, whatever the setting says. What cannot be read claims no requirement. */
export async function owedFactorReason(env: Env, userId: string): Promise<OwedFactorReason> {
  try {
    const user = await env.DB.prepare('SELECT role FROM "user" WHERE id = ? LIMIT 1').bind(userId).first<{ role: string | null }>();
    return user && (hasPrivilegedMfaRole(user.role) || await workpassMfaRequired(env, user)) ? "mfa_required" : "mfa_enrolled";
  } catch { return "mfa_enrolled"; }
}
