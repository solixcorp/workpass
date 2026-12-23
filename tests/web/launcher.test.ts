import { describe, expect, test } from "bun:test";
import { findApplications, groupApplications, monogram } from "../../web/src/features/portal/launcher";

const app = (name: string, categoryGroup: string | null = null) => ({
  slug: name, name, categoryGroup, description: null, protocol: "saml", launchUrl: "https://app.example", icon: null,
});
const names = (query: string, ...all: string[]) => findApplications(all.map((name) => app(name)), query).map(({ name }) => name);

describe("app launcher", () => {
  test("a single group has no heading, with or without a category", () => {
    expect(groupApplications([])).toEqual([]);
    expect(groupApplications([app("A"), app("B", " ")]).map(({ heading, items }) => [heading, items.length])).toEqual([[null, 2]]);
    expect(groupApplications([app("A", "협업")])[0]?.heading).toBeNull();
  });

  test("several groups keep their order and the uncategorized apps come last", () => {
    const groups = groupApplications([app("A"), app("B", "협업"), app("C", "인사"), app("D", " 협업 "), app("E", "기타")]);
    expect(groups.map(({ heading, items }) => [heading, items.map(({ name }) => name).join("")])).toEqual([["협업", "BD"], ["인사", "C"], ["기타", "AE"]]);
  });

  test("search ignores case and spaces and puts names that start with the query first", () => {
    expect(names("desk", "Demo Help Desk", "Slack", "Desk Booking")).toEqual(["Desk Booking", "Demo Help Desk"]);
    expect(names(" HELPDESK ", "Demo Help Desk", "Slack")).toEqual(["Demo Help Desk"]);
    expect(names("  ", "B", "A")).toEqual(["B", "A"]);
    expect(names("zoom", "Slack")).toEqual([]);
  });

  test("a Korean name stays found at every keystroke", () => {
    for (const typed of ["ㄱ", "구", "국", "구그", "구글"]) expect(names(typed, "구글 드라이브", "Slack")).toEqual(["구글 드라이브"]);
    for (const typed of ["ㅎ", "호", "화", "홤", "화며", "화면"]) expect(names(typed, "화면 공유")).toEqual(["화면 공유"]);
    expect(names("구글".normalize("NFD"), "구글 드라이브")).toEqual(["구글 드라이브"]);
    expect(names("슬랙", "구글 드라이브")).toEqual([]);
  });

  test("the monogram is the first letter or digit", () => {
    expect(["slack", "인사 시스템", "(신) 경비", "1Password", "인사".normalize("NFD"), "—", ""].map(monogram)).toEqual(["S", "인", "신", "1", "인", "—", "?"]);
  });
});
