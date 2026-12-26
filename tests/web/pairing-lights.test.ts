import { describe, expect, test } from "bun:test";
import { createColourDecoder, encodeColours, PAIRING_PALETTE } from "../../web/src/lib/pairing/colours";
import { light, UNLIT } from "../../web/src/features/security/pairing/lit";

describe("the colours shown on the phone", () => {
  test("each colour read is the one the computer showed, in its place", () => {
    const frames = encodeColours("3fa91c"), decoder = createColourDecoder();
    let lit = UNLIT, at = 0, code = "";
    for (const frame of [...frames, frames.at(-1)!]) {
      for (let elapsed = 0; elapsed < frame.durationMs; elapsed += 33, at += 33) {
        const progress = decoder.sample({ at, rgb: frame.colour });
        if (progress.phase === "reading") lit = light(lit, { attempt: 1, round: 1 }, progress.symbols, progress.colour);
        if (progress.phase === "decoded") code = progress.code;
      }
    }
    const data = frames.filter((frame) => frame.phase === "data").map((frame) => PAIRING_PALETTE.indexOf(frame.colour));
    expect(code).toBe("3fa91c");
    expect(lit.codes[0]).toEqual(data);
    expect(lit.codes[1]).toEqual([]);
  });

  test("the second code keeps the first, and a new attempt starts dark", () => {
    const first = light(UNLIT, { attempt: 1, round: 1 }, 1, 2);
    const second = light(first, { attempt: 1, round: 2 }, 1, 3);
    expect(second.codes).toEqual([[2], [3]]);
    expect(light(second, { attempt: 2, round: 1 }, 1, 0).codes).toEqual([[0], []]);
  });
});
