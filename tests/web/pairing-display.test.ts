import { describe, expect, test } from "bun:test";
import { deviceModel, iosVersion, IPHONE_NAMES, MACS } from "../../src/users/device-model";
import type { PairingPhone } from "../../src/mfa/pairing-contract";
import { calibrationFor, displayFor, screenSignature, zoomFor, type DisplaySample } from "../../web/src/lib/pairing/display";
import { fits, iphoneCandidatesFor, outlineFor, outlinePlacement } from "../../web/src/lib/pairing/outline";

const air: DisplaySample = {
  width: 1920, height: 1243, availWidth: 1920, devicePixelRatio: 2, platform: "MacIntel", safari: false,
  outerWidth: 970, outerHeight: 988, innerWidth: 970, innerHeight: 867, fullscreen: false,
};
const ios = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) Version/27.2 Mobile Safari/604.1";
const phone: PairingPhone = { width: 390, height: 844, pixelRatio: 3, os: "ios", kind: "phone",
  model: deviceModel(ios, { screen: [390, 844, 3] }) };

describe("full-size pairing field", () => {
  test("the 15-inch Air at 1920 wide keeps the lens visible above the bottom bar", () => {
    expect(iosVersion(ios).version).toBe("27.2");
    expect(iphoneCandidatesFor(phone).slice(0, 3)).toEqual(["iPhone 17e", "iPhone 16e", "iPhone 14"]);
    const density = displayFor(air);
    expect(density.source).toBe("known");
    expect(density.pxPerMm).toBeCloseTo(5.88, 2);
    const outline = outlineFor(phone, density.pxPerMm);
    expect(outline).toMatchObject({ assumed: true, frameKey: "iphone13", widthMm: 71.5, heightMm: 146.7 });
    expect(Math.round(outline.widthPx)).toBe(420);
    expect(Math.round(outline.heightPx)).toBe(862);
    const space = { width: air.innerWidth, height: air.innerHeight - 72 };
    expect(fits(outline, space)).toBe(false);
    expect(outlinePlacement(outline, space)).toMatchObject({ fits: false, top: 0, visibleHeight: 795, lensVisible: true, suggestFullscreen: true });
    expect(outlinePlacement(outline, { ...air, fullscreen: true })).toMatchObject({ fits: true, suggestFullscreen: false });
    expect(fits(outline, { width: 390, height: 1050 })).toBe(false);
  });

  test("each Mac scaling option has the same panel width", () => {
    for (const [, sizes] of MACS) {
      const widths = sizes.map(size => {
        const [height, width] = size.split("x").map(Number) as [number, number];
        const estimate = displayFor({ ...air, width, height });
        expect(estimate.source).toBe("known");
        return width / estimate.pxPerMm;
      });
      expect(Math.max(...widths) - Math.min(...widths)).toBeLessThan(0.01);
    }
    expect(displayFor({ ...air, width: 1512, height: 982 }).pxPerMm).toBeCloseTo(5, 8);
    expect(displayFor({ ...air, width: 2560, height: 1440 }).pxPerMm).toBeCloseTo(109 / 25.4, 8);
    const win = { ...air, width: 1536, height: 864, platform: "Win32", devicePixelRatio: 1.25 };
    expect(displayFor(win).source).toBe("guess");
    expect(zoomFor(win)).toBe(1);
    expect(displayFor({ ...win, width: 2560, height: 1440 }).pxPerMm).toBeCloseTo(4.28, 2);
    expect(displayFor({ ...win, width: 1920, height: 1080, devicePixelRatio: 1 }).pxPerMm).toBeCloseTo(3.61, 2);
  });

  test("measurements use a local screen key and survive zoom, panels and fullscreen", () => {
    const enlarged = { ...air, devicePixelRatio: 2.5, innerWidth: 540, innerHeight: 694 };
    expect(zoomFor(enlarged)).toBe(1.25);
    const saved = calibrationFor(enlarged, 4);
    expect(saved).toBe(5);
    expect(displayFor(air, saved)).toEqual({ source: "measured", pxPerMm: 5 });
    expect(screenSignature(air)).toBe(screenSignature(enlarged));
    expect(screenSignature(air)).not.toBe(screenSignature({ ...air, left: 1920 }));
    expect(screenSignature(air)).not.toBe(screenSignature({ ...air, width: 1440, height: 932 }));
    expect(displayFor(air, NaN).source).toBe("known");
    expect(displayFor(air, 9999).pxPerMm).toBe(10);
    expect(zoomFor({ ...air, innerWidth: 776 })).toBe(1);
    const safari = { ...air, safari: true };
    expect(zoomFor({ ...safari, innerWidth: 776, innerHeight: 694 })).toBe(1.25);
    expect(zoomFor({ ...safari, innerWidth: 776 })).toBe(1);
    expect(zoomFor({ ...safari, innerWidth: 640, innerHeight: 515 })).toBe(1);
    expect(zoomFor({ ...safari, fullscreen: true, innerWidth: 1280, innerHeight: 829 })).toBe(1.5);
    expect(displayFor({ ...safari, fullscreen: true, innerWidth: 1280, innerHeight: 829 }, saved).pxPerMm).toBeCloseTo(5 / 1.5);
  });

  test("exact bodies, OS-narrowed claims and nearest artwork for enlarged or new screens", () => {
    for (const model of IPHONE_NAMES) {
      const outline = outlineFor({ ...phone, model }, 4);
      expect(outline.assumed).toBeFalse();
      expect(outline.frameKey).not.toBeNull();
      expect(outline.heightPx).toBe(outline.heightMm * 4);
    }
    const mini = { ...phone, width: 375, height: 812, model: "iPhone 13 mini" };
    expect(outlineFor(mini, 5)).toMatchObject({ widthMm: 64.2, heightMm: 131.5, heightPx: 657.5, frameKey: "iphone13mini" });
    expect(outlineFor({ ...mini, model: "iPhone 11 Pro" }, 5)).toMatchObject({ widthMm: 71.4, heightMm: 144 });
    const narrowed = deviceModel("iPhone OS 14_2 Version/14.2", { screen: [375, 812, 3] });
    expect(outlineFor({ ...mini, model: narrowed }, 5).model).toBe("iPhone 11 Pro");
    const newer = deviceModel(ios, { screen: [375, 812, 3] });
    expect(newer).not.toContain("XS");
    expect(outlineFor({ ...mini, model: newer }, 5)).toMatchObject({ model: "iPhone 11 Pro", assumed: true });
    expect(outlineFor({ ...phone, model: "iPhone", width: 401, height: 873 }, 5)).toMatchObject({ assumed: true, frameKey: "iphone16pro" });
    expect(outlineFor({ ...phone, model: "iPhone", width: 360, height: 780 }, 5)).toMatchObject({ assumed: true, shape: "iphone" });
    expect(outlineFor({ ...phone, os: "android" }, 5)).toMatchObject({ assumed: false, frameKey: null });
    expect(outlineFor({ ...phone, os: "ipados", kind: "tablet" }, 5)).toMatchObject({ assumed: false, frameKey: null });
  });
});
