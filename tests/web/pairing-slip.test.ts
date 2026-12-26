import { expect, test } from "bun:test";
import { createSlipDetector } from "../../web/src/lib/pairing/slip";
import type { Rgb } from "../../web/src/lib/pairing/colours";
import locked from "./fixtures/pairing-locked.json";
import stationary from "./fixtures/pairing-stationary.json";

test("the stationary phone tolerates automatic exposure, white balance and all fades", () => {
  const detector = createSlipDetector();
  for (const [at, r, g, b] of stationary) {
    if (detector.sample({ at: at!, rgb: [r!, g!, b!] })) throw new Error(`False movement at ${at} ms`);
  }
});

test("alignment, pauses, fades, gradual drift and a short obstruction keep the round", () => {
  const detector = createSlipDetector();
  for (let at = 0; at < 18_000; at += 50) {
    const gain = 1 + 0.62 * Math.sin(at / 2400);
    const mix = at < 5000 ? 0 : Math.min(1, (at % 880) / 75, (880 - at % 880) / 75);
    const rgb: Rgb = [(91 + 95 * mix) * gain, (158 - 47 * mix) * gain, (83 + 21 * mix) * gain];
    expect(detector.sample({ at, rgb: at > 7200 && at < 7850 ? [0, 0, 0] : rgb })).toBeFalse();
  }
});

test("a sustained obstruction, alien colour, or abrupt exposure jump spends the round after 700 ms", () => {
  for (const rgb of [[0, 0, 0], [231, 17, 24], [30, 32, 31], [255, 255, 255]] as const) {
    const detector = createSlipDetector();
    for (let at = 0; at < 1000; at += 50) detector.sample({ at, rgb: [74, 125, 89] });
    for (let at = 1000; at < 1700; at += 50) expect(detector.sample({ at, rgb })).toBeFalse();
    expect(detector.sample({ at: 1700, rgb })).toBeTrue();
    detector.reset();
    expect(detector.sample({ at: 1710, rgb })).toBeFalse();
    expect(detector.sample({ at: 2800, rgb })).toBeFalse();
  }
});

/** An iPhone against the present colours: the last one of a code, green, is held until the next code starts. */
test("a phone held still through a code and the pause after it has not slipped", () => {
  const detector = createSlipDetector();
  for (const [at, r, g, b] of locked.held) {
    if (detector.sample({ at: at!, rgb: [r!, g!, b!] })) throw new Error(`False movement at ${at} ms`);
  }
});

test("a phone taken away sees the room, and is noticed within a second", () => {
  const detector = createSlipDetector();
  const noticed = locked.off.find(([at, r, g, b]) => detector.sample({ at: at!, rgb: [r!, g!, b!] }));
  expect(noticed?.[0]).toBeLessThan(1_000);
});
