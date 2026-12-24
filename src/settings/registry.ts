/**
 * Admin-controlled runtime settings. The registry is the single definition of
 * what can be changed: type, allowed range, default and the Korean copy the
 * admin screen renders. Anything not listed here cannot be stored.
 *
 * Secrets (keys, tokens, signing material) and boot-time switches never belong
 * here: they stay in the Worker environment. A stored value overrides the
 * environment variable named by `envName`; with nothing stored the
 * environment value applies, then `default`.
 */

import type { Env } from "../env";

export type SettingGroup = "organization" | "login" | "mfa" | "device-risk" | "step-up" | "activation" | "profile";

interface BaseDefinition {
  key: string;
  envName: keyof Env & string;
  group: SettingGroup;
  label: string;
  description: string;
  default: string;
}

export type SettingDefinition =
  | (BaseDefinition & { type: "enum"; options: Array<{ value: string; label: string; description?: string }> })
  | (BaseDefinition & { type: "int"; min: number; max: number; unit?: string })
  | (BaseDefinition & { type: "number"; min: number; max: number; step: number })
  | (BaseDefinition & { type: "text"; maxLength: number });

export const SETTING_GROUPS: Record<SettingGroup, { label: string; description: string }> = {
  organization: {
    label: "조직",
    description: "로그인 화면에 보이는 이름과 로고예요.",
  },
  login: {
    label: "로그인 방법",
    description: "로그인 화면에서 고를 수 있는 방법이에요.",
  },
  mfa: {
    label: "2차 인증",
    description: "누가, 어떤 방법으로 한 번 더 확인할지 정해요.",
  },
  "device-risk": {
    label: "로그인할 때 기기 확인",
    description: "얼마나 확실하게 알아본 기기를 믿을지 정해요.",
  },
  "step-up": {
    label: "추가 인증",
    description: "위험해 보이는 로그인에서 한 번 더 확인해요.",
  },
  activation: {
    label: "비밀번호 설정 링크",
    description: "처음 비밀번호를 정할 때 쓰는 링크예요.",
  },
  profile: {
    label: "사용자가 직접 바꿀 수 있는 정보",
    description: "끈 항목은 관리자만 바꿀 수 있어요.",
  },
};

export const DEFAULT_ORGANIZATION_NAME = "Solix Corporation";

export const SETTINGS: SettingDefinition[] = [
  {
    key: "organization.name",
    envName: "ORGANIZATION_NAME",
    group: "organization",
    type: "text",
    label: "조직 이름",
    description: "로그인 화면에 보여요.",
    default: DEFAULT_ORGANIZATION_NAME,
    maxLength: 64,
  },
  {
    key: "login.allow_passkey",
    envName: "LOGIN_ALLOW_PASSKEY",
    group: "login",
    type: "enum",
    label: "패스키",
    description: "지문, 얼굴, 보안 키로 비밀번호 없이 로그인해요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "login.allow_keep_signed_in",
    envName: "LOGIN_ALLOW_KEEP_SIGNED_IN",
    group: "login",
    type: "enum",
    label: "로그인 상태 유지",
    description: "브라우저를 닫아도 로그인이 풀리지 않게 고를 수 있어요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "login.allow_email_code",
    envName: "LOGIN_ALLOW_EMAIL_CODE",
    group: "login",
    type: "enum",
    label: "이메일 코드",
    description: "비밀번호 대신 이메일로 받은 코드로 로그인해요.",
    default: "off",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "login.allow_sms_code",
    envName: "LOGIN_ALLOW_SMS_CODE",
    group: "login",
    type: "enum",
    label: "문자 코드",
    description: "비밀번호 대신 인증한 휴대전화로 받은 코드로 로그인해요.",
    default: "off",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.require",
    envName: "MFA_REQUIRE",
    group: "mfa",
    type: "enum",
    label: "2차 인증을 꼭 해야 하는 사람",
    description: "고른 사람은 2차 인증을 등록해야 앱을 열 수 있어요.",
    default: "off",
    options: [
      { value: "off", label: "정하지 않음", description: "스스로 등록한 사람에게만 로그인할 때 물어봐요." },
      { value: "admins", label: "관리자만", description: "최고 관리자, 감사 전용, 사용자 지원, 앱 관리자가 모두 등록해야 해요." },
      { value: "everyone", label: "모든 사용자", description: "등록하지 않은 사람은 로그인할 때 먼저 등록해야 해요." },
    ],
  },
  {
    key: "mfa.allow_totp",
    envName: "MFA_ALLOW_TOTP",
    group: "mfa",
    type: "enum",
    label: "인증 앱",
    description: "휴대전화 앱에 나오는 6자리 코드로 확인해요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.allow_otp",
    envName: "MFA_ALLOW_OTP",
    group: "mfa",
    type: "enum",
    label: "메일, 문자 코드",
    description: "이메일이나 휴대전화로 받은 코드로 확인해요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.allow_hotp",
    envName: "MFA_ALLOW_HOTP",
    group: "mfa",
    type: "enum",
    label: "하드웨어 토큰",
    description: "버튼을 누르면 코드가 나오는 작은 기기로 확인해요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.allow_duo",
    envName: "MFA_ALLOW_DUO",
    group: "mfa",
    type: "enum",
    label: "Duo 푸시",
    description: "휴대전화의 Duo 앱에서 승인해요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.exempt_corporate_network",
    envName: "MFA_EXEMPT_CORPORATE_NETWORK",
    group: "mfa",
    type: "enum",
    label: "회사 네트워크에서 접속할 때",
    description: "등록한 회사 네트워크에서는 2차 인증을 묻지 않아요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "mfa.exempt_trusted_device",
    envName: "MFA_EXEMPT_TRUSTED_DEVICE",
    group: "mfa",
    type: "enum",
    label: "신뢰한 기기에서 접속할 때",
    description: "30일 동안 묻지 않고, VPN으로 접속하면 다시 물어봐요.",
    default: "on",
    options: [
      { value: "on", label: "켜짐" },
      { value: "off", label: "꺼짐" },
    ],
  },
  {
    key: "fingerprint.min_confidence",
    envName: "FINGERPRINT_MIN_CONFIDENCE",
    group: "device-risk",
    type: "number",
    label: "최소 기기 신뢰도",
    description: "이보다 낮게 알아본 기기는 위험한 기기로 봐요.",
    default: "0.7",
    min: 0,
    max: 1,
    step: 0.05,
  },
  {
    key: "fingerprint.max_event_age_seconds",
    envName: "FINGERPRINT_MAX_EVENT_AGE_SECONDS",
    group: "device-risk",
    type: "int",
    label: "기기 확인 결과를 쓰는 시간",
    description: "이 시간이 지난 확인 결과는 로그인에 쓰지 않아요.",
    default: "120",
    min: 30,
    max: 600,
    unit: "초",
  },
  {
    key: "step_up.challenge_ttl_seconds",
    envName: "STEP_UP_CHALLENGE_TTL_SECONDS",
    group: "step-up",
    type: "int",
    label: "추가 인증 제한 시간",
    description: "위험해 보이는 로그인은 이 시간 안에 추가 인증을 마쳐야 해요.",
    default: "900",
    min: 300,
    max: 3600,
    unit: "초",
  },
  {
    key: "activation.token_ttl_minutes",
    envName: "ACTIVATION_TOKEN_TTL_MINUTES",
    group: "activation",
    type: "int",
    label: "비밀번호 설정 링크 유효 시간",
    description: "처음 비밀번호를 정하는 링크를 열 수 있는 시간이에요.",
    default: "1440",
    min: 5,
    max: 4320,
    unit: "분",
  },
  {
    key: "profile.self_edit_name",
    envName: "PROFILE_SELF_EDIT_NAME",
    group: "profile",
    type: "enum",
    label: "이름",
    description: "꺼 두면 관리자만 바꿀 수 있어요.",
    default: "on",
    options: [
      { value: "on", label: "사용자가 바꿈" },
      { value: "off", label: "관리자만" },
    ],
  },
  {
    key: "profile.self_edit_phone_number",
    envName: "PROFILE_SELF_EDIT_PHONE_NUMBER",
    group: "profile",
    type: "enum",
    label: "휴대전화 번호",
    description: "꺼 두어도 저장된 번호를 확인하는 일은 할 수 있어요.",
    default: "on",
    options: [
      { value: "on", label: "사용자가 바꿈" },
      { value: "off", label: "관리자만" },
    ],
  },
  {
    key: "profile.self_edit_telegram_username",
    envName: "PROFILE_SELF_EDIT_TELEGRAM_USERNAME",
    group: "profile",
    type: "enum",
    label: "텔레그램 사용자 이름",
    description: "꺼 두면 관리자만 바꿀 수 있어요.",
    default: "on",
    options: [
      { value: "on", label: "사용자가 바꿈" },
      { value: "off", label: "관리자만" },
    ],
  },
  {
    key: "profile.self_edit_picture",
    envName: "PROFILE_SELF_EDIT_PICTURE",
    group: "profile",
    type: "enum",
    label: "프로필 사진",
    description: "꺼 두면 관리자만 바꾸거나 지울 수 있어요.",
    default: "on",
    options: [
      { value: "on", label: "사용자가 바꿈" },
      { value: "off", label: "관리자만" },
    ],
  },
];

const BY_KEY = new Map(SETTINGS.map((definition) => [definition.key, definition]));

export function settingDefinition(key: string): SettingDefinition | null {
  return BY_KEY.get(key) ?? null;
}

export function organizationName(env: Env): string {
  return env.ORGANIZATION_NAME?.trim() || DEFAULT_ORGANIZATION_NAME;
}

/** Validate and normalize a submitted value; throws a message safe to show. */
export function normalizeSettingValue(definition: SettingDefinition, raw: unknown): string {
  if (definition.type === "text") {
    const text = typeof raw === "string" ? raw.trim() : "";
    // eslint-disable-next-line no-control-regex
    if (text.length === 0 || text.length > definition.maxLength || /[\u0000-\u001f\u007f]/.test(text)) {
      throw new Error(`1자에서 ${definition.maxLength}자 사이의 이름을 입력하세요.`);
    }
    return text;
  }
  if (definition.type === "enum") {
    if (typeof raw === "string" && definition.options.some((option) => option.value === raw)) return raw;
    throw new Error("허용되지 않은 값입니다.");
  }
  const text = typeof raw === "number" ? String(raw) : typeof raw === "string" ? raw.trim() : "";
  const value = text === "" ? Number.NaN : Number(text);
  if (!Number.isFinite(value) || value < definition.min || value > definition.max) {
    throw new Error(`${definition.min}에서 ${definition.max} 사이의 값을 입력하세요.`);
  }
  if (definition.type === "int" && !Number.isInteger(value)) {
    throw new Error("정수를 입력하세요.");
  }
  return String(value);
}
