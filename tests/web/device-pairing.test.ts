import { describe, expect, test } from "bun:test";
import { averageCameraPixels, cameraFailure, createAlignmentDetector, mainRearCamera } from "../../web/src/lib/pairing/camera";
import {
  ALIGNMENT_COLOUR, COLOUR_PLAYBACK_MS, MIN_COLOUR_INTERVAL_MS, PAIRING_PALETTE,
  decodeColours, encodeColours, type ColourFrame, type ColourSample, type Rgb,
} from "../../web/src/lib/pairing/colours";
import { outlineFor } from "../../web/src/lib/pairing/outline";
import { initialPcPairing, pcPhase, reducePcPairing, initialPhonePairing, phonePhase, reducePhonePairing } from "../../web/src/lib/pairing/state";
import type { PairingPhone, PairingStatus } from "../../src/mfa/pairing-contract";

function random(seed: number): () => number {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state / 0x1_0000_0000;
  };
}

type Profile = { fps: number; gain: number; ambient: number; balance: Rgb; contact: number; phaseShift?: boolean };
const PROFILES: Readonly<Record<string, Profile>> = {
  room: { fps: 30, gain: 0.95, ambient: 20, balance: [1.02, 0.97, 1], contact: 0.2 },
  'dim and blue-shifted': { fps: 19, gain: 0.39, ambient: 11, balance: [0.77, 0.99, 1.4], contact: 0.55 },
  'close contact and 15 fps': { fps: 15, gain: 1.12, ambient: 4, balance: [1.08, 1.02, 0.90], contact: 1 },
  'close contact at exposure limit': { fps: 17, gain: 1.75, ambient: 6, balance: [1.07, 0.98, 0.93], contact: 1 },
};

const mix = (left: Rgb, right: Rgb, amount: number): Rgb => [0, 1, 2].map((c) => left[c]! * (1 - amount) + right[c]! * amount) as unknown as Rgb;

/** Small camera raster with defocus, vignetting, the case shadow, moiré, and moving refresh/PWM bands. */
function raster(rgb: Rgb, at: number, profile: Profile, next: () => number) {
  const edge = 8, data = new Uint8ClampedArray(edge * edge * 4);
  const gain = profile.gain * (1 + 0.14 * Math.sin(at / 1_890) + 0.06 * Math.sin(at / 29));
  const offset = (next() - 0.5) * 5;
  const switched = profile.phaseShift && at > 7_000;
  for (let pixel = 0; pixel < edge * edge; pixel++) {
    const x = pixel % edge, y = Math.floor(pixel / edge);
    const radius = Math.hypot(x - 3.5, y - 3.5) / 5;
    const vignette = 1 - profile.contact * 0.67 * radius ** 1.5;
    const band = 1 - profile.contact * 0.53 * (0.5 + 0.5 * Math.sin(at / 4 + y * 2.8));
    const blocked = x < Math.floor(profile.contact * 3) && y > 3 ? 0.12 : 1;
    for (let channel = 0; channel < 3; channel++) {
      // The image is out of focus. Each pixel integrates the same local field with residual panel structure.
      const moire = 1 + 0.06 * profile.contact * Math.sin(1.7 * x + 2.2 * y + channel * 2 + at / 600);
      const white = profile.balance[channel]! * (1 + 0.045 * Math.sin(at / 3_280 + channel));
      const lens = switched ? [0.47, 1.27, 1.2][channel]! : 1;
      const light = gain * vignette * band * blocked * moire * white * lens * rgb[channel]!;
      data[pixel * 4 + channel] = light + profile.ambient + offset + (next() - 0.5) * 9;
    }
    data[pixel * 4 + 3] = 255;
  }
  return averageCameraPixels(data);
}

function samples(frames: readonly ColourFrame[], profile: Profile, next: () => number): ColourSample[] {
  const result: ColourSample[] = [];
  let at = -(250 + 600 * next()), frameIndex = 0, start = 0;
  while (frameIndex < frames.length) {
    const frame = frames[frameIndex]!;
    if (at >= start + frame.durationMs) {
      start += frame.durationMs;
      frameIndex++;
      continue;
    }
    // Up to ~100 ms at a transition include cross-fade and a partially changed capture.
    const partial = Math.min(1, Math.max(0, (at - start) / (frame.fadeMs + 25)));
    const rgb = at < 0 ? ALIGNMENT_COLOUR : mix(frames[frameIndex - 1]?.colour ?? ALIGNMENT_COLOUR, frame.colour, partial);
    result.push({ at, rgb: raster(rgb, at, profile, next).rgb });
    at += 1_000 / profile.fps * (0.77 + 0.46 * next()) * (next() < 0.017 ? 2 : 1);
  }
  return result;
}

describe("optical pairing", () => {
  test("all transitions obey the hard flash limit including the start, data and end markers", () => {
    for (const code of ["000000", "aaaaaa", "ffffff", "123456", "030303"]) {
      const frames = encodeColours(code);
      const starts: number[] = [];
      let elapsed = 0;
      for (const [index, frame] of frames.entries()) {
        starts.push(elapsed);
        expect(frame.durationMs).toBeGreaterThanOrEqual(MIN_COLOUR_INTERVAL_MS);
        expect(frame.fadeMs).toBeGreaterThan(0);
        expect(frame.fadeMs).toBeLessThan(frame.durationMs);
        expect(frame.colour).not.toEqual(frames[index - 1]?.colour ?? ALIGNMENT_COLOUR);
        // Four colour changes must always span more than one second.
        if (index >= 3) expect(elapsed - starts[index - 3]!).toBeGreaterThan(1_000);
        elapsed += frame.durationMs;
      }
      expect(elapsed).toBe(COLOUR_PLAYBACK_MS);
    }
  });

  test("decodes through optical and timing disturbances and rejects damaged transmissions", () => {
    const tries = 48;
    let falseAccepted = 0;
    let changedCode = 0;
    const results: string[] = [];
    const correct: number[] = [];
    let negative = 0;
    for (const [index, [name, profile]] of Object.entries(PROFILES).entries()) {
      const next = random(47 + index);
      let success = 0;
      const missed: Record<string, number> = {};
      for (let run = 0; run < tries; run++) {
        const code = Math.floor(next() * 0x100_0000).toString(16).padStart(6, "0");
        const frames = encodeColours(code);
        const result = decodeColours(samples(frames, profile, next));
        if (result.phase === "decoded") {
          if (result.code === code) success++;
          else changedCode++;
        } else {
          const phase = result.phase === "unreadable" ? result.reason : result.phase;
          missed[phase] = (missed[phase] ?? 0) + 1;
        }

        const spoiled = frames.map((frame, index) => index === 9 ? { ...frame,
          colour: PAIRING_PALETTE.find((colour) => colour !== frames[8]!.colour && colour !== frames[9]!.colour && colour !== frames[10]!.colour)!,
        } : frame);
        const invalid = [spoiled, frames.slice(0, -1), frames.map((frame) => ({ ...frame, colour: PAIRING_PALETTE[Math.floor(next() * PAIRING_PALETTE.length)]! }))];
        for (const signal of invalid) {
          if (decodeColours(samples(signal, profile, next)).phase === "decoded") falseAccepted++;
          negative++;
        }
        if (decodeColours(samples(frames, { ...profile, phaseShift: true }, next)).phase === "decoded") falseAccepted++;
        negative++;
      }
      results.push(`${name} ${success}/${tries}${success === tries ? "" : ` (${JSON.stringify(missed)})`}`);
      correct.push(success);
    }
    console.info(`Optical pairing simulation: ${results.join(", ")}; ${falseAccepted}/${negative} false accepts.`);
    for (const success of correct) expect(success).toBeGreaterThanOrEqual(Math.ceil(tries * 0.90));
    expect(changedCode).toBe(0);
    expect(falseAccepted).toBe(0);
  }, 15_000);

  test("alignment checks coverage and persistence, and rear selection prefers the physical main lens", () => {
    const detector = createAlignmentDetector();
    const profile = PROFILES["close contact and 15 fps"]!;
    const next = random(58);
    expect(detector.sample({ at: 0, ...raster(ALIGNMENT_COLOUR, 0, profile, next) })).toBeFalse();
    let aligned = false;
    for (let at = 60; at <= 900; at += 60) aligned ||= detector.sample({ at, ...raster(ALIGNMENT_COLOUR, at, profile, next) });
    expect(aligned).toBeTrue();
    expect(detector.sample({ at: 940, ...raster([126, 126, 126], 940, profile, next) })).toBeFalse();
    const devices = ["Back Triple Camera", "Back Ultra Wide Camera", "Front Camera", "Back Wide Camera", "Back Telephoto Camera"];
    expect(mainRearCamera(devices.map((label, index) => ({ label, deviceId: String(index), kind: "videoinput" })))).toBe("3");
    expect(cameraFailure({ name: "NotAllowedError" })).toBe("denied");
    expect(cameraFailure({ name: "NotFoundError" })).toBe("no_camera");
    expect(cameraFailure({ name: "NotReadableError" })).toBe("busy");
  });

  test("the outline uses measured asset bounds, and automatically picks a common body for a shared screen", () => {
    const phone: PairingPhone = { kind: "phone", os: "ios", width: 393, height: 852, pixelRatio: 3, model: "iPhone 14 Pro/15/16 중 하나" };
    expect(outlineFor(phone)).toMatchObject({ shape: "iphone", assumed: true, frameKey: "iphone15", lens: { x: 0.88 } });
    const picked = outlineFor({ ...phone, model: "iPhone 14" }, 1.25);
    expect(picked).toMatchObject({ shape: "iphone", frameKey: "iphone14", aspectRatio: 71.5 / 146.7,
      reportedScreenAspectRatio: 393 / 852, imageBox: { left: -1 / 869, top: -1 / 1765 },
      screenBox: { left: 45 / 869, top: 39 / 1765, width: 780 / 869, height: 1688 / 1765 } });
    expect(picked.screenAspectRatio).toBeCloseTo(780 / 1688, 12);
    expect(picked.widthPx / outlineFor({ ...phone, model: "iPhone 14" }, 1).widthPx).toBeCloseTo(1.25, 12);
  });

  test("the two state machines tolerate a stale poll and require a second live read", () => {
    const start: PairingStatus = { id: "test", mode: "colour", state: "waiting_phone", expiresAt: 1000, now: 0, attempt: 1, round: 1, roundExpiresAt: null, phone: null, reason: null };
    const pc = reducePcPairing(initialPcPairing, { type: "started", value: { status: start } });
    expect(pcPhase(pc)).toBe("open_app");
    const ready = { ...start, state: "ready", now: 80 } as const;
    const beforeRead = reducePcPairing(pc, { type: "status", value: ready });
    expect(reducePcPairing(beforeRead, { type: "status", value: start })).toBe(beforeRead);
    expect(pcPhase(beforeRead)).toBe("start_round");

    const found = reducePhonePairing(initialPhonePairing, { type: "status", value: start });
    // Found by the app, it waits for the tap that takes it.
    expect(phonePhase(found)).toBe("enable_camera");
    const claimed = reducePhonePairing(found, { type: "claimed", value: { status: { ...ready, state: "position" }, notifications: null } });
    expect(phonePhase(claimed)).toBe("enable_camera");
    const active = reducePhonePairing(claimed, { type: "camera", value: "on" });
    const reading = reducePhonePairing(active, { type: "status", value: { ...ready, state: "reading" } });
    expect(phonePhase(reading)).toBe("calibrate");
    const second = reducePhonePairing(reading, { type: "status", value: { ...ready, round: 2 } });
    expect(phonePhase(second)).toBe("await_colours");
    expect(reducePhonePairing(second, { type: "decode", round: ready, value: { phase: "decoded", code: "000000" } })).toBe(second);
    expect(phonePhase(reducePhonePairing(second, { type: "status", value: { ...ready, round: 2, state: "verified" } }))).toBe("finish");
  });
});
