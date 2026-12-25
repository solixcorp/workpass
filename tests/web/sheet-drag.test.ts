import { describe, expect, test } from "bun:test";
import { dragCloses } from "../../web/src/lib/sheet-drag";

describe("sheet drag", () => {
  test("a short slow drag springs back, a long one closes", () => {
    expect(dragCloses(50, 0.1, 300)).toBe(false);
    expect(dragCloses(120, 0.1, 300)).toBe(true);
    expect(dragCloses(150, 0.1, 800)).toBe(false);
    expect(dragCloses(170, 0.1, 800)).toBe(true);
  });
  test("a flick closes after a few pixels; upward never", () => {
    expect(dragCloses(30, 0.8, 600)).toBe(true);
    expect(dragCloses(10, 2, 600)).toBe(false);
    expect(dragCloses(-200, 2, 600)).toBe(false);
  });
});
