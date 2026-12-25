import type { Env } from "../env";
import { mfaPolicy, passkeyAllowed } from "./policy";
import { otpEmailAvailable } from "../mail/send";
import { smsOtpAvailable } from "../sms/verification";

export const APP_MFA_METHODS = ["totp", "push", "hotp", "duo", "passkey", "email", "sms"] as const;
export type AppMfaMethod = typeof APP_MFA_METHODS[number];

export const APPROVAL_DEVICE_REQUIRED = {
  code: "approval_device_required",
  message: "이 앱은 휴대폰 승인이 필요해요. 컴퓨터에서 WorkPass 보안 > 승인 기기를 열고 등록을 시작하세요.",
} as const;

export async function availableAppMfaMethods(env: Env) {
  const allow = mfaPolicy(env).allow;
  const { workpassClientId } = await import("../auth/workpass");
  const { loadAppAccessPolicy } = await import("../access/policies");
  const workpass = await loadAppAccessPolicy(env, `oidc:${await workpassClientId(env)}`).catch(() => null);
  const passkeyEnabled = passkeyAllowed(env) && (workpass?.allowedMethods ?? "password,passkey").split(",").some((method) => method.trim() === "passkey");
  return [
    { id: "totp", label: "인증 앱(TOTP)", enabledGlobally: allow.totp },
    { id: "push", label: "휴대폰 승인", enabledGlobally: true },
    { id: "hotp", label: "보안 토큰(HOTP)", enabledGlobally: allow.hotp },
    { id: "duo", label: "Duo", enabledGlobally: allow.duo },
    { id: "passkey", label: "패스키", enabledGlobally: passkeyEnabled },
    { id: "email", label: "이메일 코드", enabledGlobally: allow.otp && otpEmailAvailable(env) },
    { id: "sms", label: "문자(SMS) 코드", enabledGlobally: allow.otp && smsOtpAvailable(env) },
  ];
}
