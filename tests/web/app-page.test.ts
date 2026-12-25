import { describe, expect, test } from "bun:test";
import { addressProblem, conditionsSummary, narrows, rulesApart, subjectsOf, tightens, type AccessPolicy } from "../../web/src/features/admin/app-access";

const policy = (over: Partial<AccessPolicy> = {}): AccessPolicy => ({
  subject: "app:wiki",
  allowedMethods: "password,passkey",
  sessionTtlSeconds: null,
  bypassWindowSeconds: 28800,
  enforcementMode: "enforce",
  requireMfa: false,
  mfaMethods: [],
  groups: [],
  requiredAccount: null,
  ...over,
});

const wiki = { slug: "wiki", name: "위키", protocol: "oidc", binding: "client-1" };

describe("an app's conditions in words", () => {
  test("only what differs from a plain app is said", () => {
    expect(conditionsSummary(null)).toBe("추가 조건 없음");
    expect(conditionsSummary(policy({ groups: ["g1"] }))).toBe("추가 조건 없음");
    expect(conditionsSummary(policy({ allowedMethods: "passkey", requireMfa: true, sessionTtlSeconds: 1800 }))).toBe("패스키 로그인만 · 2차 인증 필수(로그인할 때 한 번) · 30분까지");
    expect(conditionsSummary(policy({ requireMfa: true, enforcementMode: "observe" }))).toContain("막지 않아요");
  });

  test("the list and the sign-in gate are compared, except for WorkPass itself and links", () => {
    expect(subjectsOf(wiki)).toEqual({ portal: "app:wiki", connection: "oidc:client-1", gate: "oidc:client-1", location: "oidc:client-1" });
    // The place rule follows the connection: none for WorkPass itself or a link.
    expect(subjectsOf({ ...wiki, protected: true })).toMatchObject({ gate: null, location: null });
    expect(subjectsOf({ ...wiki, protocol: "bookmark", binding: null })).toMatchObject({ gate: null, location: null });
    expect(rulesApart(wiki, policy(), null)).toBe(true);
    expect(rulesApart(wiki, policy(), policy({ subject: "oidc:client-1", allowedMethods: "passkey,password" }))).toBe(false);
    expect(rulesApart(wiki, policy(), policy({ requireMfa: true }))).toBe(true);
    expect(rulesApart(wiki, null, null)).toBe(false);
  });
});

describe("asking before people are kept out", () => {
  test("stricter rules ask, looser and observed ones do not", () => {
    expect(tightens(null, policy({ requireMfa: true }))).toBe(true);
    expect(tightens(null, policy({ allowedMethods: "passkey" }))).toBe(true);
    expect(tightens(null, policy({ sessionTtlSeconds: 600 }))).toBe(true);
    expect(tightens(null, policy())).toBe(false);
    expect(tightens(policy({ requireMfa: true }), policy())).toBe(false);
    expect(tightens(policy({ requireMfa: true }), policy({ requireMfa: true, mfaMethods: ["totp"] }))).toBe(true);
    expect(tightens(policy({ requireMfa: true, mfaMethods: ["totp"] }), policy({ requireMfa: true, mfaMethods: ["totp", "duo"] }))).toBe(false);
    expect(tightens(null, policy({ requireMfa: true, enforcementMode: "observe" }))).toBe(false);
    // Turning the rules on for real after watching them.
    expect(tightens(policy({ requireMfa: true, enforcementMode: "observe" }), policy({ requireMfa: true }))).toBe(true);
  });

  test("fewer people ask, more do not", () => {
    const groups = (...list: string[]) => ({ mode: list.length ? "groups" : "everyone", groups: list });
    expect(narrows(groups(), groups("a"))).toBe(true);
    expect(narrows(groups("a", "b"), groups("a"))).toBe(true);
    expect(narrows(groups("a"), groups("a", "b"))).toBe(false);
    expect(narrows(groups("a"), groups())).toBe(false);
  });
});

describe("the app's address", () => {
  const bookmark = { protocol: "bookmark", launchUrl: "https://example.com/a" };
  const swa = { protocol: "swa", binding: "https://site.example.com", launchUrl: "https://site.example.com/login" };

  test("https, and needed where the app is nothing without it", () => {
    expect(addressProblem(bookmark, "https://example.com/b")).toBeNull();
    expect(addressProblem(bookmark, "http://example.com")).toContain("https://");
    expect(addressProblem(bookmark, " ")).toContain("주소를 넣으세요");
    expect(addressProblem({ protocol: "saml", launchUrl: "https://x.example.com" }, "")).toBeNull();
  });

  test("a password form stays on its own site", () => {
    expect(addressProblem(swa, "https://site.example.com/other")).toBeNull();
    expect(addressProblem(swa, "https://elsewhere.example.com/")).toContain("등록한 사이트");
  });
});
