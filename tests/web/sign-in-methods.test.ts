import { describe, expect, test } from "bun:test";
import { isOn, methodLines, nextLabel, whyNot } from "../../web/src/features/security/method-state";
import { protection } from "../../web/src/features/security/protection";
import type { EnrollmentView } from "../../web/src/lib/mfa";

type State = EnrollmentView["methods"][number]["state"];
const now = new Date("2026-12-24T03:00:00Z");

function view(states: Partial<Record<"totp" | "otp" | "hotp" | "duo", State>> = {}, over: Partial<EnrollmentView> = {}): EnrollmentView {
  const all = { totp: "available", otp: "available", hotp: "available", duo: "unconfigured", ...states } as const;
  return {
    mustEnroll: false,
    enabled: false,
    methods: Object.entries(all).map(([key, state]) => ({ key, state, label: key, description: "", stateLabel: "", actions: [], ...(key === "otp" ? { signIn: { icon: "email" } } : {}) })),
    hotpTokens: [],
    backupCodes: { available: false, label: "", description: "" },
    disable: { available: false, label: "", description: "" },
    ...over,
  } as unknown as EnrollmentView;
}
const token = (id: string, verified: boolean) => ({ id, label: id, createdAt: "2026-12-01T00:00:00Z", verified });
const lines = (of: EnrollmentView | null, over: Partial<Parameters<typeof methodLines>[1]> = {}) => {
  const all = methodLines(of, { passkeys: 0, devices: 0, passwordChangedAt: null, now, ...over });
  return { hints: Object.fromEntries(all.lines.map((line) => [line.view, line.hint])), unavailable: all.unavailable.map((entry) => entry.label), order: all.lines.map((line) => line.view) };
};

describe("the list of ways to sign in", () => {
  test("says how each stands", () => {
    const { hints, unavailable, order } = lines(view({ totp: "enrolled" }), { passkeys: 3, devices: 2, passwordChangedAt: "2026-12-22T03:00:00Z" });
    expect(order).toEqual(["passkey", "password", "totp", "otp", "hotp", "push"]);
    expect(hints).toEqual({ passkey: "패스키 3개", password: "12월 22일 변경", totp: "사용 중", otp: "설정하지 않았어요", hotp: "설정하지 않았어요", push: "휴대폰·태블릿 2대" });
    // A computer enrolled before only phones and tablets approved is no device to count, and says what to do.
    expect(lines(view({ totp: "enrolled" }), { passkeys: 0, devices: 0, computers: 1 }).hints.push).toBe("컴퓨터로는 더 이상 승인할 수 없어요. 휴대폰을 등록하세요.");
    expect(unavailable).toEqual(["Duo"]);
  });

  test("codes by text have their own line, also while the number is not confirmed", () => {
    const phone = (verified: boolean, smsAvailable = true) => ({ phone: { verified, smsAvailable } });
    const unconfirmed = lines(view({ totp: "enrolled", otp: "enrolled" }), phone(false));
    expect(unconfirmed.order).toEqual(["passkey", "password", "totp", "sms", "otp", "hotp", "push"]);
    expect(unconfirmed.hints).toMatchObject({ sms: "휴대폰 번호 확인이 필요해요", otp: "사용 중" });
    expect(lines(view(), phone(true)).hints.sms).toBe("설정하지 않았어요");
    expect(lines(view({ otp: "enrolled" }), phone(true)).hints.sms).toBe("사용 중");
    expect(lines(view(), phone(false, false)).unavailable).toContain("휴대폰으로 코드 받기");
    expect(lines(view({ otp: "blocked" }), phone(true)).unavailable).toContain("휴대폰으로 코드 받기");
  });

  test("tells none from not read, and says nothing of a password never changed", () => {
    expect(lines(view()).hints).toMatchObject({ passkey: "아직 없어요", push: "아직 없어요", password: null });
    expect(lines(view(), { passkeys: null, devices: null }).hints).toMatchObject({ passkey: "불러오지 못했어요", push: "불러오지 못했어요" });
    expect(lines(null).order).toEqual(["passkey", "password", "push"]);
    expect(lines(view(), { passkeys: "off" }).unavailable).toContain("패스키");
  });

  test("tokens count, with those still to be confirmed", () => {
    const hint = (tokens: ReturnType<typeof token>[], state: State = "available") => lines(view({ hotp: state }, { hotpTokens: tokens })).hints.hotp;
    expect(hint([token("a", true), token("b", true)], "enrolled")).toBe("토큰 2개");
    expect(hint([token("a", true), token("b", false)], "enrolled")).toBe("토큰 2개 · 1개는 확인이 필요해요");
    expect(hint([token("a", false)])).toBe("토큰 1개 · 확인이 필요해요");
    expect(hint([token("a", true)], "blocked")).toBe("토큰 1개 · 관리자가 막았어요");
  });
});

describe("a method the administrator blocked", () => {
  const blocked = { totp: "blocked", otp: "blocked" } as const;
  const off = { available: true, label: "", description: "" };

  test("is out of the way when the account does not have it", () => {
    expect(lines(view(blocked)).unavailable).toEqual(["인증 앱", "이메일 코드", "Duo"]);
    expect(isOn(view(blocked), "totp")).toBeFalse();
    expect(isOn(view(blocked), "otp")).toBeFalse();
  });

  test("keeps its page while the account has it, so it can be turned off", () => {
    const codes = view(blocked, { disable: off });
    expect(isOn(codes, "totp")).toBeFalse();
    expect(isOn(codes, "otp")).toBeTrue();
    expect(lines(codes).order).toContain("otp");
    const app = view(blocked, { disable: off, backupCodes: { ...off } });
    expect(isOn(app, "totp")).toBeTrue();
    // Also when the policy forbids it: the page says why it cannot.
    expect(isOn(view(blocked, { disable: { ...off, available: false, blockedReason: "no" } }), "otp")).toBeTrue();
  });

  test("a method the server does not name cannot be used", () => {
    expect(whyNot({ methods: [] }, "duo")).toBe("회사에서 아직 준비하지 않았어요.");
    expect(whyNot(view({ duo: "available" }), "duo")).toBeNull();
  });
});

describe("what the page says first", () => {
  test("leads somebody who must enroll to the first method there is", () => {
    expect(protection(view({}, { mustEnroll: true }), null)).toMatchObject({ tone: "warn", next: "totp" });
    expect(protection(view({ totp: "blocked" }, { mustEnroll: true }), null).next).toBe("otp");
    const none = protection(view({ totp: "blocked", otp: "unconfigured", hotp: "blocked" }, { mustEnroll: true }), 0);
    expect(none).toMatchObject({ tone: "warn", next: null });
    expect(none.text).toContain("관리자에게 문의");
  });

  test("names Duo only where there is Duo", () => {
    expect(protection(view({ duo: "available" }, { enabled: true }), 0)).toMatchObject({ tone: "ok", next: null });
    expect(protection(view({ totp: "blocked", otp: "blocked" }, { enabled: true }), 0)).toMatchObject({ tone: "warn", next: "hotp" });
  });

  test("suggests a passkey only when it is known that there is none", () => {
    const used = view({ totp: "enrolled", otp: "enrolled" }, { enabled: true });
    expect(protection(used, 0).next).toBe("passkey");
    expect(protection(used, null).next).toBeNull();
    expect(nextLabel("otp", "sms")).toBe("문자 코드 설정");
  });
});
