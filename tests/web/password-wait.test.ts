import { describe, expect, test } from "bun:test";
import { notePasswordWait, passwordWaitText, waitOfAnswer } from "../../web/src/lib/password-wait";

describe("a refused password proof says how long to wait", () => {
  test("takes the wait from Retry-After, else from the body", () => {
    expect(waitOfAnswer(new Headers({ "Retry-After": "540" }), null)).toBe(540);
    expect(waitOfAnswer(new Headers(), { code: "password_tries_exceeded", retryAfter: 61.2 })).toBe(62);
    expect(waitOfAnswer(new Headers(), { error: "x" })).toBe(0);
  });

  test("names the wait it was given or last noted, and says so plainly when unknown", () => {
    expect(passwordWaitText(900)).toBe("비밀번호 확인을 너무 많이 시도했어요. 15분 뒤에 다시 시도하세요.");
    expect(passwordWaitText(null, Date.now() + 10 * 60_000)).toContain("잠시 후");
    notePasswordWait(125, 1_000_000);
    expect(passwordWaitText(null, 1_000_000 + 5_000)).toContain("2분 뒤에");
    expect(passwordWaitText(null, 1_000_000 + 200_000)).toContain("잠시 후");
  });
});
