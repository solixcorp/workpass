import { describe, expect, test } from "bun:test";
import { chipOf, DEVICE_COOKIE, deviceLabel, deviceModel, encodeHint, IPHONE_NAMES, iosVersion, parseHint, requestDevice, type DeviceHint } from "../../src/users/device-model";

const iphone = (os: string, version: string) => `Mozilla/5.0 (iPhone; CPU iPhone OS ${os} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${version} Mobile/15E148 Safari/604.1`;
const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36";
const ANDROID = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Mobile Safari/537.36";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36 Edg/138.0.3351.55";
const named = (ua: string, hint: DeviceHint = {}) => requestDevice(new Headers({ "user-agent": ua, cookie: `a=1; ${DEVICE_COOKIE}=${encodeHint(hint)}; b=2` })).label;

describe("a device is named by its model and the browser's version", () => {
  test("Chromium on Android gives the model; a Galaxy gets its own name", () => {
    expect(named(ANDROID, { model: "SM-S928N" })).toBe("Galaxy S24 Ultra · Chrome 138");
    expect(named(ANDROID, { model: "Pixel 9 Pro" })).toBe("Pixel 9 Pro · Chrome 138");
    expect(named(ANDROID, { model: "SM-Z999N" })).toBe("Galaxy (SM-Z999N) · Chrome 138");
    expect(named(ANDROID)).toBe("Android 휴대폰 · Chrome 138");
    // An older browser still has it in the User-Agent.
    expect(named(ANDROID.replace("10; K", "14; SM-S918N Build/UP1A"))).toBe("Galaxy S23 Ultra · Chrome 138");
    expect(named("Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0")).toBe("Android 휴대폰 · Firefox 133");
  });

  test("a Mac is told by its chip and its built-in screen; on another monitor only by the chip", () => {
    expect(named(MAC, { chip: "M3", screen: [956, 1470, 2] })).toBe("MacBook Air 13 (M3) · Chrome 138");
    expect(named(MAC, { chip: "M4 Pro", screen: [982, 1512, 2] })).toBe("MacBook Pro 14 (M4 Pro) · Chrome 138");
    expect(named(MAC, { chip: "M1", screen: [900, 1440, 2] })).toBe("MacBook Air·Pro 13 (M1) · Chrome 138");
    expect(named(MAC, { chip: "M3", screen: [1080, 1920, 1] })).toBe("Mac (M3) · Chrome 138");
    // No 16-inch MacBook Pro has a plain M3: the screen is not believed.
    expect(deviceModel(MAC, { chip: "M3", screen: [1117, 1728, 2] })).toBe("Mac (M3)");
    expect(deviceModel(MAC, { screen: [956, 1470, 2] })).toBe("MacBook Air 13");
    expect(deviceModel(MAC, { screen: [1024, 1366, 2], touch: 5 })).toBe("iPad Pro 12.9·Air 13");
    expect(chipOf("ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)")).toBe("M3");
    expect(chipOf("ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Max, Unspecified Version)")).toBe("M4 Max");
    expect(chipOf("Apple M1, or similar")).toBeUndefined();
    expect(chipOf("Apple GPU")).toBeUndefined();
  });

  test("an iPhone is narrowed down by screen and iOS, and never made up", () => {
    const at = (screen: [number, number, number], os: string, version: string, picked?: string) => deviceModel(iphone(os, version), { screen, picked });
    expect(at([402, 874, 3], "18_2", "18.2")).toBe("iPhone 16 Pro");
    expect(at([420, 912, 3], "18_6", "26.0")).toBe("iPhone Air");
    expect(at([393, 852, 3], "18_2", "18.2")).toBe("iPhone 14 Pro/15/15 Pro/16 중 하나");
    expect(at([393, 852, 3], "17_5", "17.5")).toBe("iPhone 14 Pro/15/15 Pro 중 하나");
    expect(at([390, 844, 3], "18_6", "26.1")).toBe("iPhone 12~17e 중 하나");
    expect(at([393, 852, 3], "18_2", "18.2", "iPhone 15 Pro")).toBe("iPhone 15 Pro");
    expect(at([320, 693, 3], "18_2", "18.2")).toBe("iPhone");
    expect(named(iphone("18_2", "18.2"), { picked: "iPhone 15 Pro" })).toBe("iPhone 15 Pro · Safari 18.2");
    // Safari 26 says iOS 18 for good; its own version is the system's. Another browser that says 18 may be later.
    expect(iosVersion(iphone("18_6", "26.1"))).toEqual({ version: "26.1", sure: true });
    expect(iosVersion(iphone("18_6", "26.1").replace("Version/26.1", "CriOS/140.0.0.0")).sure).toBe(false);
  });

  test("Windows says 11 only when Chromium does; a record from before has the User-Agent alone", () => {
    expect(named(WINDOWS, { system: "15.0.0" })).toBe("Windows 11 PC · Edge 138.0.3351.55");
    expect(named(WINDOWS, { system: "10.0.0" })).toBe("Windows 10 PC · Edge 138.0.3351.55");
    expect(deviceLabel(WINDOWS)).toBe("Windows PC · Edge 138.0.3351.55");
    expect(deviceLabel(MAC, "MacBook Air 13 (M3)")).toBe("MacBook Air 13 (M3) · Chrome 138");
    expect(deviceLabel(null)).toBe("알 수 없는 기기");
  });

  test("the hint is the client's word: what does not look like one is left out", () => {
    expect(parseHint(encodeURIComponent(JSON.stringify({ model: "<b>x</b>", system: "1;2", screen: [1, "2", 3], touch: 999, chip: "M3; drop", picked: "관리자 노트북" })))).toEqual({});
    expect(parseHint("%")).toEqual({});
    expect(parseHint("[]")).toEqual({});
    expect(parseHint("x".repeat(2000))).toEqual({});
    expect(parseHint(encodeHint({ picked: IPHONE_NAMES[0] }))).toEqual({ picked: IPHONE_NAMES[0]! });
  });
});
