import type { Env } from "../env";
import { notifySecurity, type Notice } from "./notifications";

const password: Notice = { kind: "security_password", title: "비밀번호가 변경되었습니다", body: "본인이 변경한 것이 아니라면 관리자에게 알려주세요.", link: "/security", mail: { change: "password" } };
/** Raise it once per change: every notice that names a factor is mailed. */
export const factorAdded = (factor?: string): Notice => ({ kind: "security_mfa", title: "2차 인증 수단이 등록되었습니다", body: "보안 설정에서 인증 수단을 확인하세요.", link: "/security", mail: { change: "factor_added", factor } });
export const factorRemoved = (factor?: string): Notice => ({ kind: "security_mfa", title: "2차 인증 수단이 삭제되었습니다", body: "보안 설정에서 인증 수단을 확인하세요.", link: "/security", mail: { change: "factor_removed", factor } });
/** The number that receives the codes, with its middle hidden. */
export const phoneFactor = (phone: string): string => `휴대폰 번호 ${phone.slice(0, 3)}-****-${phone.slice(-4)} (문자 코드)`;
export const trustedDeviceAdded = (label: string): Notice => ({ kind: "security_account", title: "신뢰 기기가 등록되었습니다", body: "보안 설정에서 신뢰 기기를 확인하세요.", link: "/security", mail: { change: "trusted_device", device: label } });
export const trustedDevicesRemoved = (count: number, label?: string | null): Notice => ({
  kind: "security_account", title: "신뢰 기기가 해제되었습니다", body: "보안 설정에서 계정 상태를 확인하세요.", link: "/security",
  mail: { change: "trusted_device_removed", device: label || `기기 ${count}대` },
});
export const byAdmin = (notice: Notice): Notice => ({ ...notice, mail: { ...notice.mail!, byAdmin: true } });
const account = (title: string): Notice => ({ kind: "security_account", title, body: "보안 설정에서 계정 상태를 확인하세요.", link: "/security" });

const notices: Record<string, Notice> = {
  "opaque.register.finish": password,
  "identity.user.password_change.success_or_failure": password,
  "identity.user.password_reset.success_or_failure": byAdmin(password),
  "identity.user.password_set": password,
  "identity.user.password_reset": password,
  "identity.user.account_recovery": password,
  "mfa.hotp.enroll_verified": factorAdded("보안 토큰"),
  "mfa.hotp.admin_attach": byAdmin(factorAdded("보안 토큰")),
  "mfa.otp.enroll_verified": factorAdded("일회용 코드"),
  "authentication.passkey.registration.success_or_failure": factorAdded("패스키"),
  "authentication.passkey.delete": factorRemoved("패스키"),
  "mfa.backup_code.generate": factorAdded("백업 코드"),
  "identity.user.disable.success_or_failure": account("계정이 비활성화되었습니다"),
  "identity.user.enable.success_or_failure": account("계정이 활성화되었습니다"),
  "identity.user.role_change.success_or_failure": account("계정 역할이 변경되었습니다"),
  "identity.user.sessions_revoke.success_or_failure": account("모든 세션이 해제되었습니다"),
  "identity.user.app_sessions_revoke": account("앱에서 로그아웃되었습니다"),
  "identity.user.session_revoke.success_or_failure": account("세션이 해제되었습니다"),
  "identity.user.lockdown": account("계정이 잠겼습니다"),
  "identity.user.lockdown_lifted": account("계정 잠금이 해제되었습니다"),
};

const verifiedRemovals: Record<string, Notice> = {
  "mfa.hotp.remove": factorRemoved("보안 토큰"),
  "mfa.hotp.admin_remove": byAdmin(factorRemoved("보안 토큰")),
  "mfa.admin_reset": byAdmin(factorRemoved("패스키를 뺀 전부")),
};

export async function notifySecurityEvent(env: Env, eventType: string, userId: string | null, context?: Record<string, unknown> | null): Promise<void> {
  const notice = notices[eventType] ?? (context?.factorChanged === true ? verifiedRemovals[eventType] : undefined);
  if (notice && userId) await notifySecurity(env, userId, notice);
}
