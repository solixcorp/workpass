/**
 * Screen definition for the second-factor (step-up) challenge. Every surface
 * that shows the challenge (the sign-in screen and the portal banner) renders
 * this as-is, so wording, offered methods and field shapes live server-side.
 */

import type { Env } from "../env";
import type { OwedFactorReason } from "../mfa/policy";
import { otpChannels, otpPhoneHint } from "../mfa/otp-destination";

export interface StepUpMethodUi {
  key: "totp" | "sms" | "email" | "backup_code" | "hotp" | "duo_push" | "passkey" | "workpass_push";
  label: string;
  fieldLabel: string;
  /** otp6: six one-time digits; text: free-form code; push: approve on a device. */
  input: "otp6" | "text" | "push" | "passkey" | "number";
  description?: string;
  /** Present when the code must be requested before it can be entered. */
  send?: {
    label: string;
    hint: string;
    /** Asked first; the server compares it before anything is sent (src/mfa/otp-destination.ts). */
    confirm?: { kind: "last4" | "email"; label: string };
    /** Shown over the code field once it is on its way. */
    sent?: string;
  };
}

export interface StepUpUi {
  push?: boolean;
  title: string;
  description: string;
  submit: { label: string };
  methods: StepUpMethodUi[];
  alternatives: Array<{ label: string; action: "cancel" }>;
  banner: {
    title: string;
    description: string;
    expiredDescription: string;
    action: string;
    dialogTitle: string;
    dialogDescription: string;
  };
  messages: {
    push_denied: string;
    invalid_code: string;
    rate_limited: string;
    record_failed: string;
  };
}

const METHOD_UI: Record<StepUpMethodUi["key"], StepUpMethodUi> = {
  totp: { key: "totp", label: "인증 앱", description: "인증 앱의 6자리 코드로 확인해요.", fieldLabel: "6자리 코드", input: "otp6" },
  workpass_push: {
    key: "workpass_push", label: "휴대폰 승인", description: "등록한 휴대폰이나 태블릿에서 숫자를 골라 승인해요.",
    fieldLabel: "", input: "number",
    send: { label: "승인 요청 보내기", hint: "이 화면에 나오는 숫자를 다른 승인 기기에서 누르세요." },
  },
  sms: {
    key: "sms",
    label: "휴대폰으로 코드 받기",
    description: "문자로 6자리 코드를 보내요.",
    fieldLabel: "문자로 받은 6자리 코드",
    input: "otp6",
    send: {
      label: "문자로 코드 받기",
      hint: "등록된 휴대폰 번호의 뒷자리 4자리를 입력하면 문자를 보내요.",
      confirm: { kind: "last4", label: "휴대폰 번호 뒷자리 4자리" },
      sent: "등록된 번호로 문자를 보냈어요. 3분 안에 입력하세요.",
    },
  },
  email: {
    key: "email",
    label: "이메일로 코드 받기",
    description: "이 계정의 이메일로 코드를 보내요.",
    fieldLabel: "이메일로 받은 6자리 코드",
    input: "otp6",
    send: {
      label: "이메일로 코드 받기",
      hint: "이 계정의 이메일 주소를 입력하면 코드를 보내요.",
      confirm: { kind: "email", label: "이메일" },
      sent: "이메일로 코드를 보냈어요. 3분 안에 입력하세요.",
    },
  },
  backup_code: { key: "backup_code", label: "백업 코드", description: "저장해 둔 백업 코드 하나로 확인해요.", fieldLabel: "백업 코드", input: "text" },
  hotp: { key: "hotp", label: "보안 토큰", description: "보안 토큰의 6자리 코드로 확인해요.", fieldLabel: "토큰의 6자리 코드", input: "otp6" },
  passkey: { key: "passkey", label: "패스키", description: "등록한 패스키로 확인해요.", fieldLabel: "", input: "passkey" },
  duo_push: {
    key: "duo_push",
    label: "Duo 푸시",
    description: "휴대폰의 Duo 앱에서 승인해요.",
    fieldLabel: "",
    input: "push",
    send: { label: "푸시 보내기", hint: "휴대폰의 Duo 앱에서 승인하세요." },
  },
};

/** Why it is asked for, by reason: required by an administrator, or turned on by the person. Any other reason is about the device. */
const OWED: Record<OwedFactorReason, { screen: string; banner: string }> = {
  mfa_required: { screen: "관리자가 이 계정에 2차 인증을 필수로 정했어요.", banner: "관리자가 2차 인증을 필수로 정했어요." },
  mfa_enrolled: { screen: "이 계정에는 2차 인증이 켜져 있어요.", banner: "이 계정에는 2차 인증이 켜져 있어요." },
};

/** The screen for one account: "otp" becomes the channels a code can really reach it by. */
export async function stepUpUiFor(
  env: Env,
  userId: string,
  methods: string[],
  reasons: string[] = [],
  { phoneHintForSession, allowBackup }: { phoneHintForSession?: string; allowBackup?: boolean } = {},
): Promise<StepUpUi> {
  const channels = methods.includes("otp") ? await otpChannels(env, userId) : [];
  const ui = stepUpUi(methods.flatMap((method) => (method === "otp" ? channels : [method])), reasons, allowBackup);
  // Only successful second-factor screen responses opt in. Errors and previews use generic wording.
  if (!phoneHintForSession || !ui.methods.some((method) => method.key === "sms")) return ui;
  const last2 = await otpPhoneHint(env, userId, phoneHintForSession);
  if (!last2) return ui;
  ui.methods = ui.methods.map((method) => method.key === "sms" && method.send ? {
    ...method,
    label: `(•••) ••••-••${last2}번으로 인증 코드 받기`,
    send: { ...method.send, hint: `${last2}로 끝나는 번호의 뒷자리 4자리를 입력하세요.` },
  } : method);
  return ui;
}

export function stepUpUi(methods: string[], reasons: string[] = [], allowBackup = true): StepUpUi {
  const owed = reasons.includes("mfa_required") ? OWED.mfa_required : reasons.includes("mfa_enrolled") ? OWED.mfa_enrolled : null;
  const offered = methods.filter((method): method is StepUpMethodUi["key"] => method in METHOD_UI);
  // Backup codes ride on the authenticator-app enrollment.
  if (allowBackup && offered.includes("totp") && !offered.includes("backup_code")) offered.push("backup_code");
  return {
    title: "2단계 인증",
    description: owed
      ? `${owed.screen} 인증을 마치면 계속할 수 있어요.`
      : "새로운 기기나 위치에서 로그인했어요. 한 번 더 인증하면 계속할 수 있어요.",
    submit: { label: "확인" },
    methods: offered.map((key) => METHOD_UI[key]),
    alternatives: [{ label: "로그인 화면으로 돌아가기", action: "cancel" }],
    banner: {
      title: "추가 인증이 필요해요",
      description: owed
        ? `${owed.banner} 앱을 열기 전에 인증을 마치세요.`
        : "새로운 위치나 기기에서 로그인했어요. 앱을 열기 전에 한 번 더 인증하세요.",
      expiredDescription: "추가 인증 기한이 지났어요. 다시 로그인하세요.",
      action: "인증하기",
      dialogTitle: "2단계 인증",
      dialogDescription: "등록한 인증 수단으로 본인을 확인하세요.",
    },
    messages: {
      push_denied: "승인이 거절됐거나 시간이 지났어요.",
      invalid_code: "코드가 맞지 않거나 만료됐어요.",
      rate_limited: "시도가 너무 많아요. 잠시 후 다시 시도하세요.",
      record_failed: "인증 결과를 기록하지 못했어요. 다시 시도하세요.",
    },
  };
}
