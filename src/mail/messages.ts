/** Every mail WorkPass writes itself: the words only. Layout is in template.ts. */

import { eventLabel } from "../../web/src/lib/audit-labels";
import type { Env } from "../env";
import { renderMail, type MailContent, type RenderedMail } from "./template";

const page = (env: Env, path: string): string => `${new URL(env.AUTH_BASE_URL).origin}${path}`;

/** `90분`, `24시간`, `3일`: the largest unit that is exact. */
export function duration(minutes: number): string {
  if (minutes >= 2880 && minutes % 1440 === 0) return `${minutes / 1440}일`;
  if (minutes >= 60 && minutes % 60 === 0) return `${minutes / 60}시간`;
  return `${minutes}분`;
}

/** `2026-12-24 09:12 (한국 시간)` */
export function mailTime(at: Date): string {
  return `${new Intl.DateTimeFormat("sv-SE", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
  }).format(at)} (한국 시간)`;
}

export const secondFactorCodeMail = (env: Env, code: string, minutes: number): RenderedMail => renderMail(env, {
  title: "인증 코드를 입력하세요",
  lines: [`WorkPass 화면에 ${duration(minutes)} 안에 입력하세요. 한 번만 쓸 수 있어요.`],
  code,
  notes: ["요청하지 않았다면 다른 사람이 내 비밀번호를 알고 있을 수 있어요. 비밀번호를 바꾸세요.", "코드는 누구에게도 알려 주지 마세요."],
}, `인증 코드 ${code}`);

export const signInCodeMail = (env: Env, code: string, minutes: number): RenderedMail => renderMail(env, {
  title: "로그인 코드를 입력하세요",
  lines: [`로그인 화면에 ${duration(minutes)} 안에 입력하세요. 한 번만 쓸 수 있어요.`],
  code,
  notes: ["요청하지 않았다면 이 메일은 무시해도 돼요. 코드는 누구에게도 알려 주지 마세요."],
}, `로그인 코드 ${code}`);

/** `asked`: the person asked for it on the sign-in screen; otherwise the account is new or an administrator sent it. */
export const passwordLinkMail = (env: Env, input: { url: string; minutes: number; asked: boolean }): RenderedMail => renderMail(env, {
  title: input.asked ? "비밀번호를 다시 설정하세요" : "비밀번호를 설정하세요",
  lines: [
    `${input.asked ? "로그인 화면에서 요청한 링크예요." : "비밀번호를 설정하면 WorkPass에 로그인할 수 있어요."} ${duration(input.minutes)} 동안 한 번만 쓸 수 있어요.`,
  ],
  button: { label: "비밀번호 설정하기", url: input.url },
  notes: ["요청하지 않았다면 이 메일은 무시해도 돼요."],
});

export const invitationMail = (env: Env, input: { organization: string; admin: boolean; token: string; expiresAt: string }): RenderedMail => renderMail(env, {
  title: `${input.organization} 조직에 초대받았어요`,
  lines: [`${input.admin ? "관리자" : "멤버"}로 초대받았어요. WorkPass에 로그인하고 초대를 수락하면 바로 참여할 수 있어요.`],
  facts: [["수락 기한", mailTime(new Date(input.expiresAt))]],
  // After the #, so the code never reaches a server log.
  button: { label: "초대 수락하기", url: page(env, `/accounts#invite=${encodeURIComponent(input.token)}`) },
  notes: ["모르는 조직이라면 이 메일은 무시해도 돼요."],
});

/** `waiting`: the first proof was right and the second factor has not been answered yet. */
export type RiskyOutcome = "blocked" | "waiting" | "signed_in";
/** What the sign-in began with. */
export type SignInProof = "password" | "passkey" | "email" | "sms";

export interface RiskySignIn {
  title: string;
  outcome: RiskyOutcome;
  proof: SignInProof;
  /** What happened, in a sentence, when it is not the outcome's usual one. */
  line?: string;
  facts: { when: string; ip: string; place: string; device: string; reason: string; second?: string };
  /** What helps when it was the owner and they were kept out. */
  retry: string;
  /** One press on it signs the account out everywhere. Null when none could be made. The text message has its own. */
  signOutUrl: string | null;
}

const PASSWORD_PAGE = "/security?view=password";

const RISKY_LINES: Record<RiskyOutcome, string> = {
  blocked: "로그인 정보는 맞았지만 보안 검사에서 막았어요. 계정에는 접속되지 않았어요.",
  waiting: "로그인 정보는 맞았고 2차 인증을 기다리고 있어요. 아직 계정에는 접속되지 않았어요.",
  signed_in: "위험 신호가 있었지만 로그인됐어요. 아직 접속해 있을 수 있어요.",
};

/** What someone else must have to get this far, and what to do about it. */
const PROOFS: Record<SignInProof, { name: string; lead: string; then: string; label: string; path: string }> = {
  password: { name: "비밀번호", lead: "본인이 아니라면 비밀번호가 노출됐을 수 있어요. 지금 바꾸세요.", then: "그다음 비밀번호를 바꾸세요.", label: "비밀번호 바꾸기", path: PASSWORD_PAGE },
  passkey: { name: "패스키", lead: "본인이 아니라면 다른 사람이 내 패스키를 쓰고 있을 수 있어요. 그 패스키를 지우고 관리자에게 알려 주세요.", then: "그다음 그 패스키를 지우세요.", label: "패스키 확인하기", path: "/security?view=passkey" },
  email: { name: "이메일 코드", lead: "본인이 아니라면 다른 사람이 내 메일을 보고 있을 수 있어요. 메일 비밀번호를 바꾸고 관리자에게 알려 주세요.", then: "그다음 메일 비밀번호를 바꾸세요.", label: "보안 설정 확인하기", path: "/security" },
  sms: { name: "문자 코드", lead: "본인이 아니라면 다른 사람이 내 문자를 보고 있을 수 있어요. 관리자에게 바로 알려 주세요.", then: "그다음 관리자에게 알려 주세요.", label: "보안 설정 확인하기", path: "/security" },
};

export function riskySignInMail(env: Env, input: RiskySignIn): RenderedMail {
  const inside = input.outcome === "signed_in";
  const { facts } = input;
  const proof = PROOFS[input.proof];
  const secure = { label: proof.label, url: page(env, proof.path) };
  const signOut = input.signOutUrl ? { label: "모든 기기에서 로그아웃하기", url: input.signOutUrl } : null;
  const [button, second] = inside && signOut ? [signOut, secure] : [secure, signOut];
  return renderMail(env, {
    title: input.title,
    lines: [input.line ?? RISKY_LINES[input.outcome]],
    facts: [
      ["시각", facts.when], ["IP", facts.ip], ["위치", facts.place], ["기기", facts.device],
      ...(inside ? [["인증 방법", [proof.name, facts.second].filter(Boolean).join(" + ")] as [string, string]] : []),
      ["사유", facts.reason],
    ],
    lead: inside && signOut
      ? `본인이 아니라면 아래 버튼을 눌러 모든 기기에서 로그아웃하세요. 로그인하지 않아도 돼요. ${proof.then}`
      : proof.lead,
    button,
    ...(second ? { second } : {}),
    notes: [input.outcome === "blocked" ? `본인이 맞다면 ${input.retry} 계속 막히면 관리자에게 문의하세요.` : "본인이 맞다면 아무것도 하지 않아도 돼요."],
  });
}

export type SecurityChange = "password" | "factor_added" | "factor_removed" | "trusted_device" | "trusted_device_removed" | "new_device";

const CHANGES: Record<SecurityChange, { title: string; line: string; byAdmin: string; lead: string; label: string; path: string }> = {
  password: { title: "비밀번호가 바뀌었어요", line: "계정의 비밀번호가 새로 설정됐어요.", byAdmin: "관리자가 계정의 비밀번호를 새로 설정했어요.",
    // Whoever changed it knows the new one, the owner does not: they start on the sign-in screen.
    lead: "본인이 아니라면 로그인 화면에서 비밀번호를 다시 설정하고 관리자에게 바로 알려 주세요.", label: "보안 설정 확인하기", path: "/security" },
  factor_added: { title: "2차 인증 수단이 추가됐어요", line: "로그인할 때 쓰는 인증 수단이 계정에 추가됐어요.", byAdmin: "관리자가 계정에 인증 수단을 추가했어요.",
    lead: "본인이 아니라면 그 인증 수단을 지우고, 비밀번호를 바꾼 뒤 관리자에게 알려 주세요.", label: "인증 수단 확인하기", path: "/security" },
  factor_removed: { title: "2차 인증 수단이 삭제됐어요", line: "로그인할 때 쓰던 인증 수단이 계정에서 삭제됐어요.", byAdmin: "관리자가 계정의 인증 수단을 삭제했어요.",
    lead: "본인이 아니라면 비밀번호를 바꾸고 관리자에게 알려 주세요.", label: "인증 수단 확인하기", path: "/security" },
  trusted_device: { title: "신뢰하는 기기가 추가됐어요", line: "30일 동안 이 기기로 로그인할 때는 2차 인증을 묻지 않을 수 있어요.", byAdmin: "",
    lead: "본인이 아니라면 이 기기를 목록에서 지우고, 비밀번호를 바꾼 뒤 관리자에게 알려 주세요.", label: "신뢰하는 기기 확인하기", path: "/security?view=trusted" },
  trusted_device_removed: { title: "기기 신뢰를 해제했어요", line: "해제한 기기에서 로그인할 때 2차 인증을 다시 물을 수 있어요.", byAdmin: "관리자가 계정의 기기 신뢰를 해제했어요.",
    lead: "본인이 아니라면 비밀번호를 바꾸고 관리자에게 알려 주세요.", label: "신뢰하는 기기 확인하기", path: "/security?view=trusted" },
  new_device: { title: "새 기기에서 로그인했어요", line: "전에 쓰지 않던 기기나 위치에서 계정에 로그인했어요.", byAdmin: "",
    lead: "본인이 아니라면 비밀번호를 바꾸고 관리자에게 알려 주세요.", label: "로그인 활동 확인하기", path: "/activity" },
};

/** `what` was added or removed: named in the subject, so the list of mails already tells. */
export function securityChangeMail(env: Env, change: SecurityChange, input: { byAdmin: boolean; what?: string; facts: Array<[string, string]> }): RenderedMail {
  const text = CHANGES[change];
  return renderMail(env, {
    title: text.title,
    lines: [input.byAdmin ? text.byAdmin : text.line],
    facts: input.facts,
    lead: input.byAdmin ? "요청한 적이 없다면 관리자에게 바로 알려 주세요." : text.lead,
    button: { label: text.label, url: page(env, text.path) },
    ...(input.byAdmin ? {} : { notes: ["본인이 맞다면 아무것도 하지 않아도 돼요."] }),
  }, input.what ? `${text.title}: ${input.what}` : text.title);
}

export const ruleEventMail = (env: Env, event: { id: string; type: string; at: string; ip: string | null }): RenderedMail => {
  const label = eventLabel(event.type);
  return renderMail(env, {
    title: "알림 규칙에 맞는 활동이 있어요",
    lines: ["관리자가 만든 알림 규칙에 따라 보냈어요."],
    facts: [["활동", label], ["시각", mailTime(new Date(event.at))], ...(event.ip ? [["IP", event.ip] as [string, string]] : []), ["기록 번호", event.id]],
    button: { label: "감사 로그 보기", url: page(env, "/admin/audit") },
  }, `알림: ${label}`);
};

export const testMail = (env: Env): RenderedMail => renderMail(env, {
  title: "메일이 잘 도착했어요",
  lines: ["관리자가 메일 설정을 확인하려고 보낸 테스트 메일이에요. 이 메일이 보이면 설정이 끝났어요."],
}, "WorkPass 테스트 메일");

/** Words a policy wrote, in the same frame. The subject and the text stay exactly as written. */
export function policyMail(env: Env, subject: string, body: string): RenderedMail {
  const content: MailContent = { title: subject, lines: body.split(/\n{2,}/) };
  return { ...renderMail(env, content), text: body };
}
