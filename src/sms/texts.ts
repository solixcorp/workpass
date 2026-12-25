/**
 * Every text message WorkPass writes itself. Each one fits a single SMS: 90 bytes as the carriers count
 * them in EUC-KR (Hangul 2 bytes, ASCII and a line break 1). The carrier puts "[Web발신]" in front on its
 * own; it is never written here. Codes sent through KoreaAI Tel Verify use the provider's template instead.
 */

import type { Env } from "../env";
import type { RiskyOutcome, SignInProof } from "../mail/messages";

export const SMS_MAX_BYTES = 90;

/** Bytes in EUC-KR: one for ASCII (a line break too), two for anything else, Hangul included. */
export function smsBytes(text: string): number {
  let bytes = 0;
  for (const char of text) bytes += char.codePointAt(0)! < 0x80 ? 1 : 2;
  return bytes;
}

/**
 * The name in brackets: the organization's own once an administrator set one, else the service's.
 * The mails head with the same name.
 */
export function smsName(env: Env): string {
  return env.ORGANIZATION_NAME?.trim() || "WorkPass";
}

/**
 * `body` behind `[name] `, with the name cut short, a whole character at a time, until it fits.
 * The body itself (a code, a link) is never cut. Without any name left, the brackets go too.
 */
export function fitText(name: string, body: string): string {
  const chars = [...name];
  for (let length = chars.length; length > 0; length--) {
    const text = `[${chars.slice(0, length).join("").trimEnd()}] ${body}`;
    if (smsBytes(text) <= SMS_MAX_BYTES) return text;
  }
  return body;
}

const origin = (env: Env) => new URL(env.AUTH_BASE_URL).origin;

/** Second-factor, sign-in and phone-check codes. The code follows the word 코드, which phones read to fill it in. */
export const codeText = (env: Env, code: string): string =>
  fitText(smsName(env), `인증 코드 ${code}\n다른 사람에게 알려주지 마세요.`);

/** What an administrator sends to try the SMS settings. */
export const testText = (env: Env): string =>
  fitText(smsName(env), "테스트 문자예요\n이 문자가 보이면 설정이 끝났어요.");

const HAPPENED: Record<RiskyOutcome, string> = {
  signed_in: "위험 로그인 있었어요",
  blocked: "위험 로그인 막았어요",
  waiting: "위험 로그인 시도 있어요",
};

/**
 * Only a sign-in kept out after the right password says to change it first. Anything that got in, or
 * began with something else, says to sign out. The short link's page follows the same choice.
 */
export const passwordFirst = (outcome: RiskyOutcome, proof: SignInProof): boolean => outcome !== "signed_in" && proof === "password";

/**
 * A risky sign-in. `url` is the short sign-out link (`/t/<code>`); when none could be stored the
 * message names what to do and the service's own address instead.
 */
export function riskySignInText(env: Env, input: { outcome: RiskyOutcome; proof: SignInProof; url: string | null }): string {
  const next = input.url
    ? passwordFirst(input.outcome, input.proof) ? "본인 아니면 비번 변경" : "본인 아니면 로그아웃"
    : input.proof === "password" ? "본인 아니면 비번 변경" : "본인 아니면 보안 확인";
  return fitText(smsName(env), `${HAPPENED[input.outcome]}\n${next}\n${input.url ?? `${origin(env)}/security`}`);
}
