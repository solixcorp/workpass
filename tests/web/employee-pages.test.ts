import { describe, expect, test } from "bun:test";
import type { DeviceSession } from "../../web/src/features/security/lists";
import { protection } from "../../web/src/features/security/protection";
import { groupSessions, shortPlace, signOutOthers, trustBlockedReason } from "../../web/src/features/security/sessions";
import type { EnrollmentView } from "../../web/src/lib/mfa";

const session = (id: string, over: Partial<DeviceSession> = {}, trust: Partial<DeviceSession["trust"]> = {}): DeviceSession => ({
  id,
  createdAt: "2026-12-01T00:00:00Z",
  updatedAt: "2026-12-10T00:00:00Z",
  expiresAt: "2026-12-30T00:00:00Z",
  current: false,
  ipAddress: "203.0.113.1",
  userAgent: null,
  label: "Mac OS X Chrome",
  location: { city: "Seoul", region: "Seoul", country: "KR" },
  trust: { level: "unknown", score: 0, observedAt: null, trusted: false, canTrust: false, ...trust },
  ...over,
});

describe("signed-in devices", () => {
  test("this device first on its own, then by last activity, one row per browser and place", () => {
    const groups = groupSessions([
      session("old", { updatedAt: "2026-12-02T00:00:00Z" }),
      session("edge", { label: "Windows Edge", updatedAt: "2026-12-05T00:00:00Z" }),
      session("new", { updatedAt: "2026-12-09T00:00:00Z" }),
      session("here", { current: true, updatedAt: "2026-12-01T00:00:00Z" }),
    ]);
    expect(groups.map((group) => [group.name, group.current, group.sessions.map((s) => s.id)])).toEqual([
      ["macOS Chrome", true, ["here"]],
      ["macOS Chrome", false, ["new", "old"]],
      ["Windows Edge", false, ["edge"]],
    ]);
    expect(groups[1]!.lastActive).toBe("2026-12-09T00:00:00Z");
  });

  test("a warning or a trust is not hidden inside another row", () => {
    const groups = groupSessions([
      session("plain"),
      session("fine", {}, { level: "normal" }),
      session("risky", {}, { level: "risky" }),
      session("trusted", {}, { level: "trusted", trusted: true }),
    ]);
    expect(groups.map((group) => [group.risk, group.trusted, group.sessions.length])).toEqual([
      [null, false, 2],
      ["risky", false, 1],
      [null, true, 1],
    ]);
  });

  test("trust is offered on the newest sign-in that may have it, and otherwise the reason is said", () => {
    const [group] = groupSessions([
      session("newest", { updatedAt: "2026-12-09T00:00:00Z" }),
      session("older", {}, { level: "normal", canTrust: true }),
    ]);
    expect(group!.trustable?.id).toBe("older");
    expect(trustBlockedReason(group!)).toBeNull();
    const why = (trust: Partial<DeviceSession["trust"]>) => trustBlockedReason(groupSessions([session("a", {}, trust)])[0]!);
    expect(why({})).toContain("기기 확인 기록이 없어");
    expect(why({ level: "review" })).toContain("위험 신호");
    expect(why({ level: "trusted", trusted: true })).toBe("이미 신뢰한 기기예요.");
  });

  test("a place reads as city and country", () => {
    expect(shortPlace({ city: "Goyang-si", region: "Gyeonggi-do", country: "KR" })).toBe("Goyang-si, 대한민국");
    expect(shortPlace({ city: null, region: null, country: "DE" })).toBe("독일");
    expect(shortPlace(null)).toBe("");
  });

  test("signing out everywhere else asks again while sign-ins are left", async () => {
    let left = 230;
    let calls = 0;
    const revoke = async () => {
      calls += 1;
      left = Math.max(0, left - 100);
    };
    expect(await signOutOthers(revoke, async () => left)).toBe(0);
    expect(calls).toBe(3);
    calls = 0;
    expect(await signOutOthers(async () => void (calls += 1), async () => 4)).toBe(4);
    expect(calls).toBe(2);
  });
});

describe("what the security page says first", () => {
  type State = EnrollmentView["methods"][number]["state"];
  const view = (totp: State, otp: State, extra: { enabled?: boolean; mustEnroll?: boolean } = {}) => ({
    enabled: totp === "enrolled" || otp === "enrolled",
    mustEnroll: false,
    ...extra,
    methods: ([["totp", totp], ["otp", otp], ["hotp", "available"]] as const).map(([key, state]) => ({ key, state, label: key, description: "", stateLabel: "", actions: [] })),
  });

  test("unprotected: the authenticator app first, else what there is", () => {
    expect(protection(view("available", "available"), 0)).toMatchObject({ tone: "warn", next: "totp" });
    expect(protection(view("blocked", "available"), 0)).toMatchObject({ tone: "warn", next: "otp" });
    expect(protection(view("available", "available", { mustEnroll: true }), 0).title).toBe("2차 인증을 설정해야 해요");
    expect(protection(view("available", "available"), 1)).toMatchObject({ tone: "warn", title: "2차 인증이 꺼져 있어요" });
  });

  test("protected: one next step, and none when there is nothing to add", () => {
    expect(protection(view("available", "enrolled"), 0).next).toBe("totp");
    expect(protection(view("enrolled", "enrolled"), 0).next).toBe("passkey");
    expect(protection(view("enrolled", "enrolled"), 2)).toMatchObject({ tone: "ok", next: null, title: "계정이 잘 보호되고 있어요" });
    // Passkeys not offered here, or not read yet: none is suggested.
    expect(protection(view("enrolled", "enrolled"), null).next).toBeNull();
  });
});
