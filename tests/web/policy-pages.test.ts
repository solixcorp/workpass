import { describe, expect, test } from "bun:test";
import {
  appChoices,
  freeName,
  leavesOut,
  lockWarning,
  matcherFor,
  pickedActions,
  placeProblem,
  placesFor,
  placesLine,
  placesOf,
  RECIPES,
  summary,
  targetProblem,
  targetRef,
  toConfig,
  toDraft,
  transportFor,
  writtenDraft,
  NO_TARGET,
} from "../../web/src/features/admin/policy-logic";
import type { Binding, PolicyType } from "../../web/src/lib/policies";

const binding = (over: Partial<Binding>): Binding => ({
  id: "b1",
  target: "login",
  targetRef: "",
  policyId: "p1",
  bindUserId: null,
  bindGroupId: null,
  orderIndex: 0,
  mode: "all",
  negate: false,
  failureResult: "fail",
  enabled: true,
  policyName: "rule",
  policyType: "reputation",
  ...over,
});

const apps = [
  { slug: "wiki", name: "위키", protocol: "oidc", binding: "client-1" },
  { slug: "handbook", name: "핸드북", protocol: "bookmark", binding: null },
  { slug: "workpass", name: "WorkPass", protocol: "oidc", binding: "own", protected: true },
  { slug: "odd", name: "특수", protocol: "saml", binding: "https://sp/?a=1" },
];

describe("where a policy can be applied", () => {
  test("only where the server can check that kind", () => {
    expect(placesFor("geoip")).toEqual(["login"]);
    expect(placesFor("password")).toEqual(["password_entry"]);
    expect(placesFor("event_matcher")).toEqual(["notification_rule"]);
    for (const type of ["reputation", "geoip", "password_expiry", "password_uniqueness", "password", "event_matcher", "expression"] as PolicyType[]) {
      expect(placesFor(type)).not.toContain("user_write");
    }
    for (const recipe of RECIPES) expect(placesFor(recipe.type)).toContain(recipe.target);
  });

  test("a connection that cannot be checked is named, the worse when it blocks", () => {
    expect(placeProblem("password", binding({}))).toContain("모두 막혀요");
    expect(placeProblem("password", binding({ failureResult: "pass" }))).toBe("여기서는 검사할 수 없어요");
    expect(placeProblem("password", binding({ enabled: false }))).toBeNull();
    expect(placeProblem("reputation", binding({}))).toBeNull();
    expect(placeProblem("expression", binding({ target: "user_write" }))).toContain("검사하지 않아요");
  });

  test("apps are offered under their sign-in subject, WorkPass's own not at all", () => {
    expect(appChoices(apps).map((choice) => [choice.subject, choice.blocked])).toEqual([
      ["oidc:client-1", false],
      ["app:handbook", false],
      ["saml:https://sp/?a=1", true],
    ]);
  });

  test("the list says each place once, by name", () => {
    const places = placesOf(
      { id: "p1", type: "reputation" },
      [
        binding({ id: "a", target: "application", targetRef: "oidc:client-1" }),
        binding({ id: "b", target: "application", targetRef: "app:wiki" }),
        binding({ id: "c", enabled: false }),
        binding({ id: "d", policyId: "other" }),
      ],
      { apps },
    );
    expect(places).toHaveLength(3);
    expect(placesLine(places)).toBe("위키에 로그인할 때 · 로그인할 때 (꺼 둠)");
  });

  test("a notice whose address is gone is named", () => {
    const [place] = placesOf({ id: "p1", type: "event_matcher" }, [binding({ target: "notification_rule", targetRef: "gone" })], { rules: [] });
    expect(place).toMatchObject({ text: "삭제된 알림", problem: "받을 곳이 없어요" });
  });

  test("asking first only where people can be kept out", () => {
    expect(lockWarning("geoip", ["login"])).toContain("관리자인 나도");
    expect(lockWarning("password_expiry", ["application"])).toContain("이 앱에");
    expect(lockWarning("password_uniqueness", ["password_entry"])).toBeNull();
    expect(lockWarning("event_matcher", ["notification_rule"])).toBeNull();
    expect(lockWarning("expression", [])).toBeNull();
  });

  test("an allow list without the administrator's country is noticed", () => {
    expect(leavesOut("jp, us", "", "KR")).toBe(true);
    expect(leavesOut("kr", "", "KR")).toBe(false);
    expect(leavesOut("jp", "4766", "KR")).toBe(false);
    expect(leavesOut("jp", "", null)).toBe(false);
  });
});

describe("what is sent", () => {
  test("failures are a score below zero, both ways; other scores stay as they are", () => {
    expect(toConfig("reputation", { check: "ip", failures: "5" })).toEqual({ check: "ip", threshold: -5 });
    expect(toDraft({ type: "reputation", config: { check: "both", threshold: -3 } })).toEqual({ check: "both", failures: "3" });
    const odd = { check: "ip", threshold: 2 };
    expect(toConfig("reputation", toDraft({ type: "reputation", config: odd }))).toEqual(odd);
    expect(() => toConfig("reputation", { check: "ip", failures: "0" })).toThrow("1에서 100");
  });

  test("several events are one condition, and read back as the same picks", () => {
    expect(matcherFor(["a.b"])).toEqual({ action: "a.b" });
    const two = matcherFor(["identity.user.lockdown", "admin.setting.updated"]);
    expect(two).toEqual({ query: 'action in ("identity.user.lockdown", "admin.setting.updated")' });
    expect(pickedActions(two)).toEqual(["identity.user.lockdown", "admin.setting.updated"]);
    expect(toDraft({ type: "event_matcher", config: two })).toEqual({ events: "identity.user.lockdown admin.setting.updated" });
    expect(toConfig("event_matcher", { events: "identity.user.lockdown admin.setting.updated" })).toEqual(two);
    expect(writtenDraft({ events: "identity.user.lockdown" })).toEqual({ action: "identity.user.lockdown", app: "", clientIp: "", query: "" });
  });

  test("a condition that says more than a list of events is kept as written", () => {
    for (const config of [{ action: "x.y", clientIp: "1.2.3.4" }, { query: 'action in ("a.b") and app = "a"' }, { action: "not.offered" }]) {
      expect(toConfig("event_matcher", toDraft({ type: "event_matcher", config }))).toEqual(config);
    }
    expect(() => toConfig("event_matcher", { events: "" })).toThrow("하나 이상");
  });

  test("a location rule needs something to check, and keeps what the form does not show", () => {
    const draft = { countries: "kr, jp", asns: "", maxDistanceKm: "", checkImpossibleTravel: false };
    expect(toConfig("geoip", draft, { historyLoginCount: 5, maxDistanceKm: 10 })).toEqual({ historyLoginCount: 5, countries: ["KR", "JP"], asns: [], checkImpossibleTravel: false });
    expect(() => toConfig("geoip", { ...draft, countries: "" })).toThrow("하나는");
    expect(() => toConfig("geoip", { ...draft, countries: "Korea" })).toThrow("두 글자");
  });

  test("one address makes the notice it is", () => {
    expect(transportFor(" a@example.com ")).toEqual({ kind: "email", to: "a@example.com" });
    expect(transportFor("https://hooks.example.com/x")).toEqual({ kind: "webhook", url: "https://hooks.example.com/x" });
    expect(() => transportFor("http://hooks.example.com/x")).toThrow("https://");
  });

  test("the two places everyone passes through have no reference; the others need one", () => {
    expect(targetRef({ ...NO_TARGET, target: "login" })).toBe("");
    expect(targetRef({ ...NO_TARGET, target: "password_entry" })).toBe("");
    expect(targetRef({ ...NO_TARGET, target: "application", app: "oidc:c" })).toBe("oidc:c");
    expect(targetProblem({ ...NO_TARGET, target: "application" })).toBe("앱을 골라 주세요.");
    expect(targetProblem({ ...NO_TARGET, target: "notification_rule" })).toContain("이메일");
    expect(targetProblem({ ...NO_TARGET, target: "notification_rule", rule: "r1" })).toBeNull();
    expect(targetProblem(NO_TARGET)).toBeNull();
  });

  test("a name not taken yet", () => {
    expect(freeName("block", [])).toBe("block");
    expect(freeName("block", ["block", "block-2"])).toBe("block-3");
  });

  test("a policy is one sentence with its own numbers", () => {
    expect(summary({ type: "reputation", config: { check: "ip", threshold: -5 } })).toBe("같은 IP에서 로그인을 5번 실패하면 막아요");
    expect(summary({ type: "geoip", config: { countries: ["KR"], asns: [] } })).toBe("대한민국에서만");
    expect(summary({ type: "event_matcher", config: { action: "identity.user.lockdown" } })).toBe("계정이 잠김");
  });
});
