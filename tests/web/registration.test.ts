import { describe, expect, test } from "bun:test";
import { answered, moved, prepareDomains, prepareField, preparePrompt, registrationProblems, type ProfilePrompt, type PromptDraft, type RegistrationField } from "../../web/src/lib/registration";

const team: RegistrationField = { key: "team", label: "Team", required: true };
const site: RegistrationField = { key: "site", label: "Site", required: false };

describe("registration settings", () => {
  test("domains as people type them", () => {
    expect(prepareDomains(" @Example.com, example.co.kr\nexample.com ")).toEqual({ error: null, body: ["example.com", "example.co.kr"] });
    expect(prepareDomains("  ")).toEqual({ error: null, body: [] });
    for (const wrong of ["example", "a@b.com", "https://b.com", "-a.com"]) expect(prepareDomains(wrong).error).not.toBeNull();
  });

  test("a question is added at the end or changed in its place", () => {
    const added = prepareField({ key: " site ", label: " Site ", placeholder: " ", required: false }, [team], null);
    expect(added).toEqual({ error: null, body: [team, site] });
    const changed = prepareField({ key: "team", label: "Squad", placeholder: "Design", required: false }, [team, site], 0);
    expect(changed).toEqual({ error: null, body: [{ key: "team", label: "Squad", placeholder: "Design", required: false }, site] });
    expect(prepareField({ key: "site", label: "x", placeholder: "", required: false }, [team, site], 0).error).toContain("이미");
    expect(prepareField({ key: "부서", label: "x", placeholder: "", required: false }, [], null).error).toContain("영문");
  });

  test("moving stays inside the list", () => {
    expect(moved(["a", "b", "c"], 0, 2)).toEqual(["b", "c", "a"]);
    expect(moved(["a", "b"], 0, -1)).toEqual(["a", "b"]);
  });
});

describe("profile questions", () => {
  const draft: PromptDraft = { attributeKey: "site", label: "Site", description: " ", fieldType: "select", options: [" Seoul ", "Seoul", "", "Busan"], minLoginCount: "2", targetGroupIds: [], required: true, position: 3, enabled: true };

  test("choices are cleaned, and gone for a typed answer", () => {
    const choice = preparePrompt(draft, []);
    expect(choice.error === null && choice.body).toMatchObject({ options: ["Seoul", "Busan"], minLoginCount: 2, position: 3, description: "" });
    const text = preparePrompt({ ...draft, fieldType: "text" }, []);
    expect(text.error === null && text.body.options).toEqual([]);
  });

  test("what the server would refuse is said first", () => {
    expect(preparePrompt({ ...draft, options: [" "] }, []).error).toContain("하나 이상");
    expect(preparePrompt(draft, [{ attributeKey: "site" } as ProfilePrompt]).error).toContain("이미");
    for (const minLoginCount of ["", "0", "1.5", "10001"]) expect(preparePrompt({ ...draft, minLoginCount }, []).error).toContain("로그인 수");
  });

  test("only real answers are sent", () => {
    expect(answered([{ attributeKey: "a" }, { attributeKey: "b" }, { attributeKey: "c" }], { a: " x ", b: "  ", other: "y" })).toEqual({ a: "x" });
  });
});

test("the sign-up form names every field that is missing", () => {
  expect(registrationProblems({ name: " ", email: "a@b", values: {} }, [team, site])).toEqual({
    name: expect.any(String),
    email: expect.any(String),
    fields: { team: expect.any(String) },
  });
  expect(registrationProblems({ name: "A", email: " a@example.com ", values: { team: "x" } }, [team, site])).toBeNull();
});
