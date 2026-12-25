import { describe, expect, test } from "bun:test";
import { detailSections } from "../../web/src/features/me/my-details";

describe("추가 정보 sections", () => {
  test("nothing kept makes no section", () => {
    expect(detailSections({ fields: [], attributes: [] })).toEqual([]);
  });

  test("groups the profile fields, keeps their order, and puts the attributes last", () => {
    const sections = detailSections({
      fields: [
        { key: "nickName", label: "별명", group: "identity", value: "민" },
        { key: "title", label: "직함", group: "work", value: "개발자" },
        { key: "department", label: "부서", group: "work", value: "플랫폼" },
      ],
      attributes: [{ key: "team.code", value: "P-7" }],
    });
    expect(sections.map((section) => [section.title, section.rows.map((row) => row.label)])).toEqual([
      ["이름과 호칭", ["별명"]],
      ["업무", ["직함", "부서"]],
      ["속성", ["team.code"]],
    ]);
  });

  test("attribute values read as words: yes, no, a dash for null, numbers as they are", () => {
    const [custom] = detailSections({ fields: [], attributes: [{ key: "a", value: true }, { key: "b", value: false }, { key: "c", value: null }, { key: "d", value: 0 }] });
    expect(custom!.rows.map((row) => row.value)).toEqual(["예", "아니요", "—", "0"]);
  });
});
