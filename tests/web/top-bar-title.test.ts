import { describe, expect, test } from "bun:test";
import { headingText, scrolledUnder } from "../../web/src/lib/top-bar-title";

describe("top bar title", () => {
  test("shows only once the heading has gone up under the bar", () => {
    expect(scrolledUnder({ bottom: 120, width: 300, height: 32 }, 52)).toBe(false);
    expect(scrolledUnder({ bottom: 60, width: 300, height: 32 }, 52)).toBe(false);
    expect(scrolledUnder({ bottom: 52, width: 300, height: 32 }, 52)).toBe(true);
    expect(scrolledUnder({ bottom: -400, width: 300, height: 32 }, 52)).toBe(true);
  });

  test("a heading with no box (hidden) does not count", () => {
    expect(scrolledUnder({ bottom: 0, width: 0, height: 0 }, 52)).toBe(false);
  });

  test("reads the heading's words on one line", () => {
    expect(headingText({ textContent: "  승인\n  기기 " } as Element)).toBe("승인 기기");
    expect(headingText(null)).toBe("");
  });
});
