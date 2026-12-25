import { describe, expect, test } from "bun:test";
import { conditionsSummary, rulesApart, tightens, type AccessPolicy } from "../../web/src/features/admin/app-access";
import { frequencyOf, frequencyText, secondsOf } from "../../web/src/features/admin/mfa-frequency";

const time = (amount: string, unit: "minutes" | "hours" = "minutes") => ({ every: "time" as const, amount, unit });

describe("how often an app asks for the second factor", () => {
  test("what is stored is what the form shows and saves again", () => {
    for (const stored of [null, 0, 60, 90, 1800, 3600, 5400, 7200, 86_400]) {
      expect(secondsOf(frequencyOf(stored), stored)).toEqual({ seconds: stored });
    }
    expect(frequencyOf(undefined).every).toBe("sign-in");
    expect(frequencyOf(7200)).toEqual(time("2", "hours"));
    expect(frequencyOf(5400)).toEqual(time("90"));
  });

  test("one minute to 24 hours, in whole numbers", () => {
    expect(secondsOf(time("1"), null)).toEqual({ seconds: 60 });
    expect(secondsOf(time(" 24 ", "hours"), null)).toEqual({ seconds: 86_400 });
    expect(secondsOf(time("1440"), null)).toEqual({ seconds: 86_400 });
    for (const wrong of [time("0"), time("1441"), time("25", "hours")]) expect(secondsOf(wrong, null)).toEqual({ problem: "1분에서 24시간 사이로 입력하세요." });
    for (const wrong of [time("1.5"), time("-3"), time("1e3"), time("서른")]) expect(secondsOf(wrong, null)).toEqual({ problem: "시간은 숫자로만, 소수점 없이 입력하세요." });
    expect(secondsOf(time(""), 60)).toEqual({ problem: "시간을 입력하세요." });
  });

  test("a time that was changed is not taken for the stored one", () => {
    expect(secondsOf(time("2"), 90)).toEqual({ seconds: 90 });
    expect(secondsOf(time("2", "hours"), 90)).toEqual({ seconds: 7200 });
    expect(secondsOf({ ...time("abc"), every: "opening" }, 90)).toEqual({ seconds: 0 });
  });

  test("in words", () => {
    expect([null, 0, 60, 5400, 86_400, 90].map(frequencyText)).toEqual(["로그인할 때 한 번", "앱을 열 때마다", "1분마다", "1시간 30분마다", "24시간마다", "1분 30초마다"]);
  });
});

describe("the frequency among an app's conditions", () => {
  const policy = (over: Partial<AccessPolicy> = {}): AccessPolicy => ({
    subject: "app:wiki", allowedMethods: "password,passkey", sessionTtlSeconds: null, bypassWindowSeconds: 0, enforcementMode: "enforce",
    requireMfa: true, mfaMethods: [], groups: [], requiredAccount: null, ...over,
  });
  const wiki = { slug: "wiki", name: "위키", protocol: "oidc", binding: "client-1" };

  test("it is said with the second factor, and only with it", () => {
    expect(conditionsSummary(policy({ mfaMaxAgeSeconds: 0 }))).toBe("2차 인증 필수(앱을 열 때마다)");
    expect(conditionsSummary(policy({ mfaMaxAgeSeconds: 1800, sessionTtlSeconds: 600 }))).toBe("2차 인증 필수(30분마다) · 10분까지");
    expect(conditionsSummary(policy({ requireMfa: false, mfaMaxAgeSeconds: 0 }))).toBe("추가 조건 없음");
  });

  test("two copies that ask differently are apart, unless neither asks", () => {
    expect(rulesApart(wiki, policy({ mfaMaxAgeSeconds: null }), policy({ mfaMaxAgeSeconds: 0 }))).toBe(true);
    expect(rulesApart(wiki, policy(), policy({ mfaMaxAgeSeconds: null }))).toBe(false);
    expect(rulesApart(wiki, policy({ requireMfa: false }), policy({ requireMfa: false, mfaMaxAgeSeconds: 0 }))).toBe(false);
  });

  test("being asked more often keeps nobody out", () => {
    expect(tightens(policy(), policy({ mfaMaxAgeSeconds: 0 }))).toBe(false);
  });
});
