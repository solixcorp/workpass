import { describe, expect, test } from "bun:test";
import { pdfOf, textOf } from "../../web/src/features/security/backup-file";

describe("backup codes as a file", () => {
  test("the text file has every code, the account and when they were made", () => {
    const text = textOf({ codes: ["AAAAA-11111", "BBBBB-22222"], account: "a@example.com", madeAt: "12월 26일" });
    expect(text).toContain("계정: a@example.com");
    expect(text).toContain("12월 26일");
    expect(text.split("\r\n")).toEqual(expect.arrayContaining(["AAAAA-11111", "BBBBB-22222"]));
    expect(textOf({ codes: ["x"], account: null, madeAt: "" })).not.toContain("계정");
  });

  test("the PDF points at each of its objects and holds the picture unchanged", async () => {
    const jpeg = new Uint8Array([0xff, 0xd8, 0, 200, 13, 10, 0xff, 0xd9]);
    const bytes = Buffer.from(await pdfOf(jpeg, 2, 3).arrayBuffer());
    const file = bytes.toString("latin1");
    expect(file.startsWith("%PDF-1.4\n")).toBeTrue();
    expect(file.endsWith("%%EOF\n")).toBeTrue();
    const table = Number(/startxref\n(\d+)\n/.exec(file)![1]);
    expect(file.slice(table, table + 4)).toBe("xref");
    const offsets = [...file.matchAll(/^(\d{10}) 00000 n $/gm)].map((match) => Number(match[1]));
    expect(offsets).toHaveLength(5);
    offsets.forEach((offset, index) => expect(file.slice(offset).startsWith(`${index + 1} 0 obj\n`)).toBeTrue());
    expect(bytes.includes(Buffer.from(jpeg))).toBeTrue();
  });
});
