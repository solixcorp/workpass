import { describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import type { RiskyOutcome, SignInProof } from "../../src/mail/messages";
import { alertMessages, describeAttempt } from "../../src/security/risky-login-alert";
import { codeText, fitText, riskySignInText, SMS_MAX_BYTES, smsBytes, testText } from "../../src/sms/texts";

const PRODUCTION = { AUTH_BASE_URL: "https://auth.solixllc.com" } as Env;
const SHORT = "https://auth.solixllc.com/t/K7MX4PQA";
const OUTCOMES: RiskyOutcome[] = ["signed_in", "blocked", "waiting"];
const PROOFS: SignInProof[] = ["password", "passkey", "email", "sms"];

/** Every text WorkPass writes, for one deployment. */
function everyText(env: Env, url = SHORT): Array<[string, string]> {
  const risky = OUTCOMES.flatMap((outcome) => PROOFS.flatMap((proof) => [
    [`${outcome} ${proof} with link`, riskySignInText(env, { outcome, proof, url })],
    [`${outcome} ${proof} without link`, riskySignInText(env, { outcome, proof, url: null })],
  ] as Array<[string, string]>));
  return [["code", codeText(env, "482913")], ["test", testText(env)], ...risky];
}

const NAMES = [
  undefined, "솔릭스", "솔릭스 물류", "Solix Corporation", "주식회사 솔릭스코퍼레이션 물류사업본부 서울지사",
  "A Very Long Organization Name Incorporated International", "가".repeat(60), "a가".repeat(30), "물류 🚚 팀",
];

describe("bytes as carriers count them", () => {
  test("Hangul is 2, ASCII and a line break 1", () => {
    expect(smsBytes("")).toBe(0);
    expect(smsBytes("abc 123")).toBe(7);
    expect(smsBytes("\n")).toBe(1);
    expect(smsBytes("위험")).toBe(4);
    expect(smsBytes("[WorkPass] 위험 로그인 있었어요")).toBe(31);
  });
});

describe("the texts", () => {
  test("read as written, at their size", () => {
    const signedIn = riskySignInText(PRODUCTION, { outcome: "signed_in", proof: "password", url: SHORT });
    const blocked = riskySignInText(PRODUCTION, { outcome: "blocked", proof: "password", url: SHORT });
    expect(signedIn).toBe(`[WorkPass] 위험 로그인 있었어요\n본인 아니면 로그아웃\n${SHORT}`);
    expect(smsBytes(signedIn)).toBe(89);
    expect(blocked).toBe(`[WorkPass] 위험 로그인 막았어요\n본인 아니면 비번 변경\n${SHORT}`);
    expect(smsBytes(blocked)).toBe(90);
    expect(codeText(PRODUCTION, "482913")).toBe("[WorkPass] 인증 코드 482913\n다른 사람에게 알려주지 마세요.");
    expect(testText(PRODUCTION)).toBe("[WorkPass] 테스트 문자예요\n이 문자가 보이면 설정이 끝났어요.");
  });

  test("every one fits one SMS for any organization name, and keeps its code or link whole", () => {
    for (const name of NAMES) {
      const env = { ...PRODUCTION, ORGANIZATION_NAME: name } as Env;
      for (const [what, text] of everyText(env)) {
        expect(smsBytes(text), `${name} ${what}`).toBeLessThanOrEqual(SMS_MAX_BYTES);
        expect(text, `${name} ${what}`).toStartWith("[");
        expect(text).not.toContain("Web발신");
        expect(text).not.toContain("\uFFFD");
      }
      expect(codeText(env, "482913")).toContain("인증 코드 482913\n");
      for (const [what, text] of everyText(env).filter(([what]) => what.endsWith("with link"))) expect(text.split("\n").at(-1), what).toBe(SHORT);
    }
  });

  test("a long name is cut whole characters at a time, and only as far as needed", () => {
    const name = "주식회사 솔릭스코퍼레이션 물류사업본부";
    const text = riskySignInText({ ...PRODUCTION, ORGANIZATION_NAME: name } as Env, { outcome: "blocked", proof: "password", url: SHORT });
    const shown = text.slice(1, text.indexOf("]"));
    expect(name.startsWith(shown)).toBe(true);
    expect(shown).toBe(shown.trimEnd());
    // One more character would not fit.
    expect(smsBytes(text)).toBeGreaterThan(SMS_MAX_BYTES - 2);
    expect(codeText({ ...PRODUCTION, ORGANIZATION_NAME: "솔릭스 물류" } as Env, "482913")).toStartWith("[솔릭스 물류] ");
    // Nothing of a name is left: no empty brackets.
    expect(fitText("이름", "가".repeat(44))).toBe("가".repeat(44));
  });

  test("an emoji is not split in half", () => {
    const text = fitText("물류🚚팀", "가".repeat(40));
    expect([...text].every((char) => char !== "\uD83D" && char !== "\uDE9A")).toBe(true);
  });

  test("without a link the text still says what to do and where", () => {
    const text = riskySignInText(PRODUCTION, { outcome: "signed_in", proof: "password", url: null });
    expect(text).toBe("[WorkPass] 위험 로그인 있었어요\n본인 아니면 비번 변경\nhttps://auth.solixllc.com/security");
    expect(text).not.toContain("로그아웃");
    expect(riskySignInText(PRODUCTION, { outcome: "blocked", proof: "email", url: null })).toContain("본인 아니면 보안 확인\n");
  });

  test("a sign-in that began with something else than the password does not say to change it", () => {
    for (const proof of ["passkey", "email", "sms"] as const) {
      expect(riskySignInText(PRODUCTION, { outcome: "blocked", proof, url: SHORT })).not.toContain("비번");
    }
  });

  test("the risky alert puts the short link in the text and the long one in the mail", () => {
    const ctx = describeAttempt({ ip: "211.108.12.34", device: "Mac OS X Chrome", geo: null });
    const mailUrl = "https://auth.solixllc.com/sign-out#AAAAAAAAAAAAAAAAAAAAAA";
    const { mail, sms } = alertMessages(PRODUCTION, ["bot_detected"], ctx, "signed_in", { signOutUrl: mailUrl, textUrl: SHORT });
    expect(mail.text).toContain(mailUrl);
    expect(mail.text).not.toContain("/t/");
    expect(sms).toEndWith(SHORT);
    expect(sms).not.toContain("sign-out");
  });
});
