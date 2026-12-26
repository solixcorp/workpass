import { describe, expect, test } from "bun:test";
import { ASKED_KEY, askedAlready, markAsked, trustProblem, trustRule, trustSaid } from "../../web/src/features/portal/session-trust";
import { TOLD_KEY, tellSessionApp, toldAlready } from "../../web/src/features/install/session-app";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import { SETTINGS_SECTIONS, sectionOf, settingText, stepChoices, type SettingEntry } from "../../web/src/lib/admin-settings";

const memory = () => {
  const data = new Map<string, string>();
  return { getItem: (key: string) => data.get(key) ?? null, setItem: (key: string, value: string) => void data.set(key, value) };
};

describe("asking to trust this device", () => {
  test("a sign-in that was answered is not asked again, and the next sign-in is", () => {
    const store = memory();
    expect(askedAlready("one", store)).toBeFalse();
    markAsked("one", store);
    expect(askedAlready("one", store)).toBeTrue();
    expect(askedAlready("two", store)).toBeFalse();
    markAsked("two", store);
    expect(store.getItem(ASKED_KEY)).toBe("two");
    expect(askedAlready("one", store)).toBeFalse();
  });

  test("storage that is missing or broken is no reason to fail", () => {
    const broken = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
    expect(() => markAsked("one", broken)).not.toThrow();
    expect(askedAlready("one", broken)).toBeFalse();
    expect(askedAlready("one", null)).toBeFalse();
  });

  test("what is said on success and on each refusal", () => {
    expect(trustRule(30, 90)).toBe("30일 동안 쓰지 않거나 로그인한 지 90일이 지나면 다시 로그인해야 해요.");
    expect(trustSaid(7, 14)).toBe("이 기기를 신뢰해요. 쓰는 동안은 로그인이 이어지고, 7일 동안 쓰지 않거나 로그인한 지 14일이 지나면 다시 로그인해야 해요.");
    const refused = (status: number, body: unknown) => trustProblem(new ApiError(status, "x", body));
    expect(refused(409, { code: "not_offered" })).toEqual({ text: "로그인한 지 시간이 지나서 지금은 신뢰할 수 없어요. 다시 로그인하면 물어볼게요.", final: true });
    expect(refused(403, { code: "device_risk" })).toEqual({ text: "VPN이나 프록시가 확인돼서 지금은 이 기기를 신뢰할 수 없어요.", final: true });
    for (const other of [refused(403, { code: "forbidden" }), refused(500, null), trustProblem(new Error("offline"))]) {
      expect(other).toEqual({ text: "신뢰하지 못했어요. 잠시 후 다시 시도해 주세요.", final: false });
    }
  });
});

describe("the sign-in lengths in the settings", () => {
  const entry = (over: Partial<SettingEntry>): SettingEntry => ({
    key: "session.trusted_days", group: "login", label: "신뢰한 기기의 로그인 기간", description: "", type: "int", default: "30", value: "30", source: "default", updatedAt: null,
    options: [{ value: "7", label: "7일" }, { value: "14", label: "14일" }, { value: "30", label: "30일" }, { value: "90", label: "90일" }], ...over,
  });

  test("the four are in the login section, and the two old ones are gone", () => {
    const keys = SETTINGS_SECTIONS.find((section) => section.value === "sign-in")?.keys ?? [];
    for (const key of ["session.idle_days", "session.max_days", "session.trusted_idle_days", "session.trusted_days"]) expect(sectionOf(key)?.value).toBe("sign-in");
    expect(keys.filter((key) => key.startsWith("session."))).toEqual(["session.idle_days", "session.max_days", "session.trusted_idle_days", "session.trusted_days"]);
    for (const key of ["session.lifetime_hours", "session.app_days"]) expect(sectionOf(key)?.value).not.toBe("sign-in");
  });

  test("a whole number with choices reads by the server's names", () => {
    expect(settingText(entry({}))).toBe("30일");
    expect(settingText(entry({}), "90")).toBe("90일");
    expect(stepChoices(entry({})).map((option) => option.value)).toEqual(["7", "14", "30", "90"]);
  });

  test("a stored value that is no choice is kept in its place", () => {
    expect(stepChoices(entry({ value: "20" })).map((option) => option.value)).toEqual(["7", "14", "20", "30", "90"]);
  });
});

describe("telling the server that the sign-in is used as the installed app", () => {
  const post = (outcome: () => unknown) => {
    const calls: number[] = [];
    return { calls, run: async () => { calls.push(1); return outcome(); } };
  };

  test("an answer of 200 or 409 is remembered for that sign-in only", async () => {
    for (const outcome of [() => ({ expiresAt: "x" }), () => { throw new ApiError(409, "x", { code: "not_offered" }); }]) {
      const store = memory();
      const sent = post(outcome);
      await tellSessionApp("one", sent.run, store);
      await tellSessionApp("one", sent.run, store);
      expect(sent.calls).toHaveLength(1);
      expect(store.getItem(TOLD_KEY)).toBe("one");
      expect(toldAlready("two", store)).toBeFalse();
      await tellSessionApp("two", sent.run, store);
      expect(sent.calls).toHaveLength(2);
    }
  });

  test("no connection or a server error is not remembered, and nothing is thrown", async () => {
    for (const failure of [new NetworkError("offline"), new ApiError(500, "x", null), new ApiError(403, "x", null)]) {
      const store = memory();
      await tellSessionApp("one", async () => { throw failure; }, store);
      expect(store.getItem(TOLD_KEY)).toBeNull();
    }
  });

  test("storage that is broken is no reason to fail", async () => {
    const broken = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
    await expect(tellSessionApp("one", async () => ({}), broken)).resolves.toBeUndefined();
    await expect(tellSessionApp("one", async () => ({}), null)).resolves.toBeUndefined();
  });
});
