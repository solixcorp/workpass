import { describe, expect, test } from "bun:test";
import { failureText, impersonationNote, lockNote, usernameProblem, waitText } from "../../web/src/features/me/account-text";
import { ApiError } from "../../web/src/lib/api";

/** The six a person can be kept from changing, with the particle each takes as the last one named. */
const ITEMS = [["프로필 사진", "은"], ["이름", "은"], ["이메일", "은"], ["로그인 이름", "은"], ["휴대폰", "은"], ["텔레그램 사용자 이름", "은"]] as const;

describe("the note under a section", () => {
  test("says nothing when nothing is closed", () => {
    expect(lockNote([])).toBeNull();
  });

  test("every combination names exactly the closed items, with the right particle", () => {
    for (let mask = 1; mask < 1 << ITEMS.length; mask += 1) {
      const chosen = ITEMS.filter((_, index) => mask & (1 << index));
      const labels = chosen.map(([label]) => label);
      const note = lockNote(labels)!;
      expect(note.endsWith(`${labels.at(-1)}${chosen.at(-1)![1]} 관리자만 바꿀 수 있어요.`)).toBe(true);
      for (const [label] of ITEMS) {
        // "이름" is also inside "로그인 이름" and "텔레그램 사용자 이름": count the whole items.
        const named = note.replace(/(과|와|은|는) /g, ", ").split(", ").includes(label);
        expect(named).toBe(labels.includes(label));
      }
    }
  });

  test("two are joined with 과 or 와, more with commas", () => {
    expect(lockNote(["이름", "이메일"])).toBe("이름과 이메일은 관리자만 바꿀 수 있어요.");
    expect(lockNote(["휴대폰", "텔레그램 사용자 이름"])).toBe("휴대폰과 텔레그램 사용자 이름은 관리자만 바꿀 수 있어요.");
    expect(lockNote(["프로필 사진", "이름", "이메일"])).toBe("프로필 사진, 이름, 이메일은 관리자만 바꿀 수 있어요.");
  });
});

describe("the note for an administrator signed in as the person", () => {
  test("names what is closed to them, with 을 or 를", () => {
    expect(impersonationNote([])).toBeNull();
    expect(impersonationNote(["이메일"])).toBe("다른 사용자로 접속한 동안에는 이메일을 바꿀 수 없어요.");
    expect(impersonationNote(["휴대폰", "이메일", "로그인 이름"])).toBe("다른 사용자로 접속한 동안에는 휴대폰, 이메일, 로그인 이름을 바꿀 수 없어요.");
    expect(impersonationNote(["휴대폰", "이메일"])).toBe("다른 사용자로 접속한 동안에는 휴대폰과 이메일을 바꿀 수 없어요.");
  });
});

describe("waits and login names", () => {
  test("seconds, then minutes", () => {
    expect([waitText(9), waitText(60), waitText(899), waitText(3599)]).toEqual(["9초", "1분", "14분 59초", "59분 59초"]);
    expect([waitText(3600), waitText(3601), waitText(40000), waitText(86400)]).toEqual(["1시간", "1시간 1분", "11시간 7분", "24시간"]);
  });

  test("a login name is checked before it is sent", () => {
    for (const fine of ["abc", "Avery.Stone_1", "a-b", "a".repeat(32), "me@example.com"]) expect(usernameProblem(fine, "me@example.com")).toBeNull();
    for (const wrong of ["", "ab", "a".repeat(33), ".abc", "한글이름", "a b c", "other@example.com"]) expect(usernameProblem(wrong, "me@example.com")).toBeString();
  });
});

describe("refusals", () => {
  const refused = (status: number, body: Record<string, unknown>) => new ApiError(status, typeof body.error === "string" ? body.error : "x", body);

  test("say what is left and how long to wait", () => {
    expect(failureText(refused(400, { reason: "wrong", attemptsLeft: 3 }), "phone")).toBe("코드가 맞지 않아요. 3번 더 입력할 수 있어요.");
    expect(failureText(refused(429, { reason: "too_soon", retryAfterSeconds: 42 }), "email")).toBe("조금 전에 메일을 보냈어요. 42초 뒤에 다시 받을 수 있어요.");
    expect(failureText(refused(429, { code: "code_locked", reason: "too_many_attempts", retryAfterSeconds: 900 }), "phone")).toContain("15분 뒤에");
  });

  test("name the newer reasons", () => {
    expect(failureText(refused(403, { reason: "impersonation_not_allowed" }), "phone")).toContain("다른 사용자로 접속한 동안");
    expect(failureText(refused(403, { reason: "email_group_rule_conflict" }), "email")).toBe("이 주소로 바꾸면 속한 그룹이 달라져요. 직접 바꿀 수 없으니 관리자에게 변경을 요청하세요.");
    expect(failureText(refused(403, { reason: "name_group_rule_conflict" }), "name")).toContain("이 이름으로 바꾸면 속한 그룹이 달라져요");
    expect(failureText(refused(409, { reason: "stale" }), "name")).toContain("그 사이에");
    expect(failureText(refused(429, { reason: "too_many", retryAfterSeconds: 300 }), "username")).toBe("로그인 이름을 너무 자주 바꿨어요. 5분 뒤에 다시 시도하세요.");
    expect(failureText(refused(429, { reason: "too_many", retryAfterSeconds: 300 }), "email")).toContain("코드를 너무 많이");
    expect(failureText(refused(429, { reason: "too_many", retryAfterSeconds: 40000 }), "phone")).toBe("코드를 너무 많이 요청했어요. 11시간 7분 뒤에 다시 시도하세요.");
    expect(failureText(refused(503, { reason: "verification_unavailable" }), "phone")).toContain("본인 확인 상태를 불러오지 못했어요");
    expect(failureText(refused(503, { reason: "budget_unavailable" }), "username")).toContain("지금은 요청을 처리할 수 없어요");
    expect(failureText(refused(409, { reason: "username_conflict" }), "username")).toContain("로그인 이름은 쓸 수 없어요");
    expect(failureText(refused(403, { reason: "field_locked", field: "username" }), "username")).toContain("잠갔어요");
  });

  test("tell unconfigured SMS from a check that cannot run", () => {
    expect(failureText(refused(409, { reason: "unavailable" }), "phone")).toContain("문자를 보낼 수 없어요");
    expect(failureText(refused(503, { reason: "unavailable" }), "phone")).toContain("코드를 확인할 수 없어요");
  });

  test("keep the server's Korean for a reason they do not know", () => {
    expect(failureText(refused(403, { reason: "something_new", error: "서버가 한 말" }), "phone")).toBe("서버가 한 말");
    expect(failureText(refused(500, { error: "Internal server error" }), "phone")).toBe("처리하지 못했어요. 잠시 후 다시 시도하세요.");
  });
});
