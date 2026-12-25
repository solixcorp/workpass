import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { frameArt, type FrameArt } from "../../web/src/features/security/pairing/frame-art";
import { IPHONE_FRAMES, iphoneFrameKey, type IphoneFrameKey } from "../../web/src/lib/pairing/iphone-frames";
import { outlineFor } from "../../web/src/lib/pairing/outline";
import { iphoneCandidates } from "../../src/users/device-model";

/** The alpha channel of an 8-bit, non-interlaced RGBA PNG. */
function alphaOf(file: string): { width: number; alpha: Uint8Array } {
  const bytes = readFileSync(file);
  let offset = 8, width = 0, height = 0;
  const data: Buffer[] = [];
  while (offset < bytes.length) {
    const length = bytes.readUInt32BE(offset), type = bytes.toString("ascii", offset + 4, offset + 8);
    const chunk = bytes.subarray(offset + 8, offset + 8 + length);
    offset += 12 + length;
    if (type === "IHDR") {
      width = chunk.readUInt32BE(0); height = chunk.readUInt32BE(4);
      if (chunk[8] !== 8 || chunk[9] !== 6 || chunk[12] !== 0) throw new Error(`${file}: not 8-bit RGBA`);
    } else if (type === "IDAT") data.push(chunk);
    else if (type === "IEND") break;
  }
  const raw = inflateSync(Buffer.concat(data)), stride = width * 4, pixels = new Uint8Array(stride * height);
  let at = 0;
  for (let y = 0; y < height; y++) {
    const filter = raw[at++]!;
    for (let x = 0; x < stride; x++) {
      const left = x >= 4 ? pixels[y * stride + x - 4]! : 0, up = y ? pixels[(y - 1) * stride + x]! : 0;
      const corner = x >= 4 && y ? pixels[(y - 1) * stride + x - 4]! : 0;
      let value = raw[at++]!;
      if (filter === 1) value += left;
      else if (filter === 2) value += up;
      else if (filter === 3) value += (left + up) >> 1;
      else if (filter === 4) {
        const guess = left + up - corner, a = Math.abs(guess - left), b = Math.abs(guess - up), c = Math.abs(guess - corner);
        value += a <= b && a <= c ? left : b <= c ? up : corner;
      }
      pixels[y * stride + x] = value & 255;
    }
  }
  const alpha = new Uint8Array(width * height);
  for (let index = 0; index < alpha.length; index++) alpha[index] = pixels[index * 4 + 3]!;
  return { width, alpha };
}

// The screens iPhones have (src/users/device-model.ts), to find each frame's model and its measured body.
const SCREENS = [[320, 568, 2], [375, 667, 2], [414, 736, 3], [375, 812, 3], [414, 896, 2], [414, 896, 3], [390, 844, 3],
  [428, 926, 3], [393, 852, 3], [430, 932, 3], [402, 874, 3], [420, 912, 3], [440, 956, 3]] as const;
const MARGIN_MM = 6, LENS_CLEARANCE_MM = 3;

function measured() {
  const result = new Map<IphoneFrameKey, { model: string; opaque: number; clearMm: number }>();
  for (const [width, height, pixelRatio] of SCREENS) {
    for (const model of iphoneCandidates("Mozilla/5.0 (iPhone; CPU iPhone OS like Mac OS X)", { screen: [width, height, pixelRatio] })) {
      const key = iphoneFrameKey(model);
      if (!key || result.has(key)) continue;
      const outline = outlineFor({ kind: "phone", os: "ios", model, width, height, pixelRatio });
      const frame = IPHONE_FRAMES[key];
      const bodyWidth = frame.body[2] - frame.body[0], bodyHeight = frame.body[3] - frame.body[1];
      const { width: imageWidth, alpha } = alphaOf(`${import.meta.dir}/../../web/public/phone-frames/${key}.png`);
      const pxPerMm = bodyWidth / outline.widthMm;
      const cx = frame.body[0] + outline.lens!.x * bodyWidth, cy = frame.body[1] + outline.lens!.y * bodyHeight;
      const radius = MARGIN_MM * pxPerMm;
      let opaque = 0, nearest = Infinity;
      for (let y = Math.floor(cy - radius); y <= cy + radius; y++) {
        for (let x = Math.floor(cx - radius); x <= cx + radius; x++) {
          const distance = Math.hypot(x - cx, y - cy);
          if (distance > radius || alpha[y * imageWidth + x]! < 128) continue;
          opaque++;
          nearest = Math.min(nearest, distance);
        }
      }
      result.set(key, { model, opaque, clearMm: Math.min(MARGIN_MM, nearest / pxPerMm) });
    }
  }
  return result;
}

describe("iPhone artwork around the colour", () => {
  const frames = measured();

  test("every frame is measured", () => {
    expect([...frames.keys()].sort()).toEqual(Object.keys(IPHONE_FRAMES).sort());
  });

  test("the artwork is drawn only where the rear lens is over the clear screen", () => {
    for (const [key, { opaque, clearMm }] of frames) {
      const expected: FrameArt = opaque === 0 ? "art" : clearMm >= LENS_CLEARANCE_MM ? "cover" : "mask";
      expect(`${key}: ${frameArt(key)}`).toBe(`${key}: ${expected}`);
    }
  });

  test("the thick-bezel models keep the colour over the whole body", () => {
    // The lens itself sits over the bezel there.
    for (const key of ["iphone8", "iphone8plus", "iphonese2"] as const) expect(frames.get(key)!.clearMm).toBeLessThan(0.5);
  });
});
