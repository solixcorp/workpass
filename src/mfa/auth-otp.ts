import { getCurrentAuthEndpointContext } from "@better-auth/core/context";
import { APIError } from "better-auth/api";
import type { Env } from "../env";
import { KoreaAiTelRateLimitError } from "../sms/koreaaitel";
import { rememberOtpChannel } from "./otp-channel";
import { OTP_CHANNEL_HEADER } from "./otp-destination";
import { checkOtpChallenge, sendOtpWithFallback } from "./otp-senders";

// Better Auth resolves either an existing session or a signed, pending
// two-factor login before calling the OTP storage adapter. Bind our challenge
// to that same principal. Never take a user or a verification ID from JSON.
async function loginSubject() {
  const ctx = getCurrentAuthEndpointContext();
  const { session, createAuthCookie, secret, internalAdapter } = ctx.context;
  if (session) return { userId: session.user.id, binding: `session:${session.session.id}` };
  const key = await ctx.getSignedCookie?.(createAuthCookie("two_factor").name, secret);
  const pending = key && await internalAdapter.findVerificationValue(key);
  if (!pending || pending.expiresAt.getTime() <= Date.now()) throw new APIError("UNAUTHORIZED");
  return { userId: pending.value, binding: `login:${key}` };
}

function unavailable(error: unknown): never {
  if (error instanceof KoreaAiTelRateLimitError) {
    throw new APIError("TOO_MANY_REQUESTS", { message: "잠시 후 다시 요청하세요." }, error.headers);
  }
  throw new APIError("SERVICE_UNAVAILABLE", { message: "인증 코드 요청을 처리하지 못했습니다." });
}

/**
 * Verify v2 never returns the code. Use Better Auth's custom storage callbacks
 * so its normal single-use consumption, attempt counting, lockout and session
 * issuance still run. Dispatch before storage, since the plugin only logs
 * failures in its later sendOTP callback and would otherwise report success.
 */
export function authOtpOptions(env: Env) {
  const period = 3;
  return {
    period,
    sendOTP() { /* Delivered in storeOTP.encrypt, including for email. */ },
    storeOTP: {
      async encrypt(otp: string) {
        const subject = await loginSubject();
        // The channel the person chose and confirmed; the audit middleware is the only one to set it.
        const chosen = getCurrentAuthEndpointContext().headers?.get(OTP_CHANNEL_HEADER);
        const channel = chosen === "sms" || chosen === "email" ? chosen : undefined;
        try {
          return (await sendOtpWithFallback(env, { ...subject, ttlSeconds: period * 60, otp }, channel)).digest;
        } catch (error) { return unavailable(error); }
      },
      async decrypt(stored: string) {
        const { userId, binding } = await loginSubject();
        const code: string = getCurrentAuthEndpointContext().body.code;
        let result;
        try {
          result = await checkOtpChallenge(env, userId, binding, stored, code);
        } catch (error) { return unavailable(error); }
        // The plugin compares the return value to the input. A mismatch follows
        // its normal failed-attempt path and preserves the challenge for retry.
        if (result === "wrong") return code + "!";
        if (result === "expired") throw new APIError("BAD_REQUEST", { message: "코드가 만료되었습니다." });
        if (result === "exhausted") throw new APIError("TOO_MANY_REQUESTS", { code: "OTP_EXHAUSTED", message: "새 코드를 요청하세요." });
        await rememberOtpChannel(env, userId, code, result);
        return code;
      },
    },
  };
}
