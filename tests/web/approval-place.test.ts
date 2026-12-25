import { describe, expect, test } from "bun:test";
import { deviceDetails } from "../../src/users/device";
import { notificationsMessage } from "../../src/mfa/push-routes";
import { approvalPlace, thisBrowser, type Registered } from "../../web/src/lib/approval-place";
import { sentLine, toldText, viaText } from "../../web/src/lib/deliveries";
import { onComputer, pretendingPhone } from "../../web/src/lib/approval-place";
import { whatIsRegistered } from "../../web/src/lib/enroll-text";
import { browserName, deviceAndBrowser, OPEN_PATHS, openLink, pageAddress } from "../../web/src/lib/open-in-browser";
import { notificationsText, notifySupport, platformOf } from "../../web/src/lib/push-notify";

const UA = {
  iphoneSafari: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
  iphoneChrome: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
  iphoneFirefox: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15",
  iphoneEdge: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/131.0.2903.68 Mobile/15E148 Safari/605.1.15",
  iphoneKakao: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 KAKAOTALK 10.8.5",
  iphoneInstagram: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 360.0.0.30.109",
  androidChrome: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
  androidSamsung: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
  androidWhale: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Whale/3.28.1.2 Mobile Safari/537.36",
  androidEdge: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 EdgA/131.0.2903.87",
  androidNaver: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 NAVER(inapp; search; 2000; 12.10.4)",
  androidLine: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 Line/14.21.0",
  androidTablet: "Mozilla/5.0 (Linux; Android 14; SM-X710N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  macSafari: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
  windowsChrome: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  windowsEdge: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86",
};
const ORIGIN = "https://auth.solixllc.com";
const at = (userAgent: string, { touchPoints = 0, standalone = false } = {}) => thisBrowser({ userAgent, touchPoints, standalone });
const enrolled = (id: string, label: string, userAgent: string, standalone = false): Registered => {
  const details = deviceDetails(userAgent);
  return { id, label, kind: details.kind, usable: details.kind !== "computer", os: details.os, browser: details.browser, standalone };
};
const place = (here: ReturnType<typeof at>, devices: Registered[], held: string[] = [], path: keyof typeof OPEN_PATHS = "approvals") =>
  approvalPlace({ here, devices, held, origin: ORIGIN, path });

describe("what a User-Agent says (src/users/device.ts)", () => {
  test("browsers, apps and kinds", () => {
    const seen = Object.fromEntries(Object.entries(UA).map(([name, ua]) => [name, deviceDetails(ua)]));
    expect(seen.iphoneSafari).toEqual({ kind: "phone", os: "ios", browser: "safari", inApp: false });
    expect(seen.iphoneChrome!.browser).toBe("chrome");
    expect(seen.iphoneFirefox!.browser).toBe("firefox");
    expect(seen.iphoneEdge!.browser).toBe("edge");
    expect(seen.iphoneKakao).toEqual({ kind: "phone", os: "ios", browser: "kakaotalk", inApp: true });
    expect(seen.iphoneInstagram).toMatchObject({ browser: "instagram", inApp: true });
    expect(seen.androidChrome).toEqual({ kind: "phone", os: "android", browser: "chrome", inApp: false });
    expect(seen.androidSamsung!.browser).toBe("samsung");
    expect(seen.androidWhale!.browser).toBe("whale");
    expect(seen.androidEdge!.browser).toBe("edge");
    expect(seen.androidNaver).toMatchObject({ browser: "naver", inApp: true });
    expect(seen.androidLine).toMatchObject({ browser: "line", inApp: true });
    expect(seen.androidTablet).toMatchObject({ kind: "tablet", os: "android" });
    expect(seen.macSafari).toEqual({ kind: "computer", os: "macos", browser: "safari", inApp: false });
    expect(seen.windowsEdge).toMatchObject({ kind: "computer", os: "windows", browser: "edge" });
  });

  test("an iPad that says it is a Mac shows by its touch points; a Mac has none", () => {
    expect(deviceDetails(UA.macSafari, { touchPoints: 5 })).toEqual({ kind: "tablet", os: "ipados", browser: "safari", inApp: false });
    expect(deviceDetails(UA.macSafari, { touchPoints: 0 }).kind).toBe("computer");
  });
});

describe("where a request can be approved (web/src/lib/approval-place.ts)", () => {
  const safari = enrolled("safari", "내 iPhone", UA.iphoneSafari);

  test("this browser holds the key of a phone: it approves here", () => {
    expect(place(at(UA.iphoneSafari), [safari], ["safari"])).toEqual({ state: "here", deviceId: "safari" });
  });

  test("a. the same phone, another browser: a link opens the same page in the one with the key", () => {
    expect(place(at(UA.iphoneChrome), [safari])).toEqual({
      state: "elsewhere", computer: false,
      spots: [{ kind: "open", label: "내 iPhone", browser: "safari", link: "x-safari-https://auth.solixllc.com/a" }],
    });
    // /ciba?request=… opens as /ciba: nothing from the address bar goes into the link.
    expect(place(at(UA.iphoneChrome), [safari], [], "ciba")).toMatchObject({ spots: [{ link: "x-safari-https://auth.solixllc.com/ciba" }] });
  });

  test("a. several browsers with keys: one row each", () => {
    const firefox = enrolled("fx", "내 iPhone", UA.iphoneFirefox);
    const result = place(at(UA.iphoneChrome), [safari, firefox]);
    expect(result).toMatchObject({ state: "elsewhere", spots: [
      { kind: "open", browser: "safari", link: "x-safari-https://auth.solixllc.com/a" },
      { kind: "open", browser: "firefox", link: `firefox://open-url?url=${encodeURIComponent("https://auth.solixllc.com/a")}` },
    ] });
  });

  test("e. an app's own browser is treated like another browser", () => {
    expect(place(at(UA.iphoneKakao), [safari])).toMatchObject({ spots: [{ kind: "open", browser: "safari" }] });
    const chrome = enrolled("chrome", "내 갤럭시", UA.androidChrome);
    expect(place(at(UA.androidNaver), [chrome])).toMatchObject({ spots: [{
      kind: "open", browser: "chrome",
      link: `intent://auth.solixllc.com/a#Intent;scheme=https;package=com.android.chrome;S.browser_fallback_url=${encodeURIComponent("https://auth.solixllc.com/a")};end`,
    }] });
    // Even an app that sends a Chrome User-Agent of its own is never told to open itself.
    expect(place(at(UA.androidLine), [chrome])).toMatchObject({ spots: [{ kind: "open", browser: "chrome" }] });
  });

  test("b. the same browser without the key: no link into itself, register again; the other devices stay listed", () => {
    const tablet = enrolled("tab", "회사 태블릿", UA.androidTablet);
    expect(place(at(UA.iphoneSafari), [safari, tablet])).toEqual({ state: "elsewhere", computer: false, spots: [
      { kind: "key-missing", label: "내 iPhone", browser: "safari", standalone: false },
      { kind: "elsewhere", label: "회사 태블릿", browser: "chrome", standalone: false },
    ] });
  });

  test("c. registered in the home-screen app: no link reaches it", () => {
    const home = enrolled("home", "내 iPhone (홈 화면)", UA.iphoneSafari, true);
    expect(place(at(UA.iphoneSafari), [home])).toMatchObject({ spots: [{ kind: "home-screen", label: "내 iPhone (홈 화면)" }] });
    expect(place(at(UA.iphoneChrome), [home])).toMatchObject({ spots: [{ kind: "home-screen" }] });
    // The home-screen app itself without its key: register again.
    expect(place(at(UA.iphoneSafari, { standalone: true }), [home])).toMatchObject({ spots: [{ kind: "key-missing", standalone: true }] });
    // From the home-screen app to a key in Safari, a link does.
    expect(place(at(UA.iphoneSafari, { standalone: true }), [safari])).toMatchObject({ spots: [{ kind: "open", link: "x-safari-https://auth.solixllc.com/a" }] });
    // Both registered: the one that opens comes first.
    expect(place(at(UA.iphoneChrome), [home, safari])).toMatchObject({ spots: [{ kind: "open" }, { kind: "home-screen" }] });
  });

  test("d. a computer reaches no phone with a link: it names where, without one", () => {
    const result = place(at(UA.windowsChrome), [safari]);
    expect(result).toEqual({ state: "elsewhere", computer: true, spots: [{ kind: "elsewhere", label: "내 iPhone", browser: "safari", standalone: false }] });
    expect(place(at(UA.macSafari), [safari])).toMatchObject({ computer: true });
    // A computer that holds an old key still approves nothing.
    expect(place(at(UA.windowsChrome), [safari], ["safari"])).toMatchObject({ state: "elsewhere", computer: true });
  });

  test("an iPad is a tablet of the same system as an iPhone", () => {
    const ipad = at(UA.macSafari, { touchPoints: 5 });
    expect(ipad).toMatchObject({ kind: "tablet", os: "ipados" });
    expect(place(ipad, [enrolled("chrome", "내 iPhone", UA.iphoneChrome)])).toMatchObject({ spots: [{ kind: "open", link: "googlechromes://auth.solixllc.com/a" }] });
  });

  test("another phone of another system, or an old device that never said what it is: go there", () => {
    expect(place(at(UA.androidChrome), [safari])).toMatchObject({ spots: [{ kind: "elsewhere", label: "내 iPhone" }] });
    expect(place(at(UA.iphoneSafari), [{ id: "old", label: "내 휴대폰", kind: "phone", usable: true, os: null, browser: null }])).toMatchObject({ spots: [{ kind: "elsewhere", label: "내 휴대폰" }] });
  });

  test("no phone or tablet registered: register this one, or on a computer, the phone", () => {
    const laptop: Registered = { id: "laptop", label: "회사 노트북", kind: "computer", usable: false, os: "windows", browser: "chrome" };
    expect(place(at(UA.iphoneSafari), [laptop])).toEqual({ state: "none", computer: false });
    expect(place(at(UA.windowsChrome), [laptop], ["laptop"])).toEqual({ state: "none", computer: true });
  });
});

describe("links into another browser (web/src/lib/open-in-browser.ts)", () => {
  test("only our origin and the fixed paths", () => {
    expect(pageAddress("https://auth.solixllc.com/evil/path?x=1#y", "approvals")).toBe("https://auth.solixllc.com/a");
    expect(pageAddress(ORIGIN, "devices")).toBe("https://auth.solixllc.com/security?view=push&add=1");
    expect(Object.values(OPEN_PATHS)).toEqual(["/a", "/ciba", "/security?view=push&add=1"]);
    expect(openLink("ios", "chrome", "https://auth.solixllc.com/a?next=https://evil.example", "ciba")).toBe("googlechromes://auth.solixllc.com/ciba");
  });

  test("the iOS table: Safari, Chrome, Firefox, Edge; nothing for what has no address scheme", () => {
    expect(openLink("ios", "safari", ORIGIN, "approvals")).toBe("x-safari-https://auth.solixllc.com/a");
    expect(openLink("ipados", "chrome", ORIGIN, "approvals")).toBe("googlechromes://auth.solixllc.com/a");
    expect(openLink("ios", "firefox", ORIGIN, "approvals")).toBe("firefox://open-url?url=https%3A%2F%2Fauth.solixllc.com%2Fa");
    expect(openLink("ios", "edge", ORIGIN, "approvals")).toBe("microsoft-edge-https://auth.solixllc.com/a");
    for (const browser of ["whale", "opera", "samsung", "kakaotalk", "naver"] as const) expect(openLink("ios", browser, ORIGIN, "approvals")).toBeNull();
  });

  test("the Android table: an intent for each browser's package, back to the same page without it", () => {
    const fallback = encodeURIComponent("https://auth.solixllc.com/a");
    const packages = { chrome: "com.android.chrome", samsung: "com.sec.android.app.sbrowser", firefox: "org.mozilla.firefox", edge: "com.microsoft.emmx", whale: "com.naver.whale", opera: "com.opera.browser" } as const;
    for (const [browser, app] of Object.entries(packages)) {
      expect(openLink("android", browser as keyof typeof packages, ORIGIN, "approvals")).toBe(`intent://auth.solixllc.com/a#Intent;scheme=https;package=${app};S.browser_fallback_url=${fallback};end`);
    }
    expect(openLink("android", "kakaotalk", ORIGIN, "approvals")).toBeNull();
  });

  test("no link for a computer, an unknown browser, or Safari on a plain-http dev origin", () => {
    expect(openLink("windows", "chrome", ORIGIN, "approvals")).toBeNull();
    expect(openLink("ios", null, ORIGIN, "approvals")).toBeNull();
    expect(openLink("ios", "safari", "http://localhost:5173", "approvals")).toBeNull();
    expect(openLink("ios", "chrome", "http://localhost:5173", "approvals")).toBe("googlechrome://localhost:5173/a");
  });

  test("the device's own name first, its browser after", () => {
    expect(deviceAndBrowser("내 iPhone", "safari")).toBe("내 iPhone의 Safari");
    expect(deviceAndBrowser("iOS Safari", "safari")).toBe("iOS Safari");
    expect(deviceAndBrowser("내 갤럭시", "samsung")).toBe("내 갤럭시의 삼성 인터넷");
    expect(deviceAndBrowser("내 휴대폰", null)).toBe("내 휴대폰");
    expect(browserName("whale")).toBe("웨일");
  });
});

describe("where a request went, in words (web/src/lib/deliveries.ts)", () => {
  test("claims only what was accepted, and says what did not go out", () => {
    expect(viaText({ via: ["sms", "push"] })).toBe("문자, 알림");
    expect(viaText({ via: ["push"], missed: ["sms"] })).toBe("알림 · 문자는 보내지 못했어요");
    expect(viaText({ via: ["open"], missed: ["sms", "push"] })).toBe("문자는 보내지 못했어요 · 알림은 보내지 못했어요 · WorkPass를 열면 보여요");
    expect(viaText({ via: ["open"] })).toBe("WorkPass를 열면 보여요");
    expect(toldText(["sms", "push"])).toBe("문자와 알림으로 알려요");
    expect(toldText(["open"])).toBe("WorkPass를 열면 요청이 보여요");
  });

  test("a text goes to the phone, a notification to where it shows", () => {
    expect(sentLine({ label: "내 iPhone", kind: "phone", browser: "safari", via: ["sms", "push"] })).toBe("내 iPhone에 문자와 알림을 보냈어요.");
    expect(sentLine({ label: "내 iPhone", kind: "phone", browser: "safari", via: ["sms"] })).toBe("내 iPhone에 문자를 보냈어요.");
    expect(sentLine({ label: "회사 태블릿", kind: "tablet", browser: "chrome", via: ["push"] })).toBe("회사 태블릿의 Chrome에 알림을 보냈어요.");
    // The installed app goes by the device's name alone.
    expect(sentLine({ label: "내 iPhone", kind: "phone", standalone: true, via: ["push"] })).toBe("내 iPhone에 알림을 보냈어요.");
    expect(sentLine({ label: "내 iPhone", kind: "phone", standalone: true, via: ["open"] })).toBe("내 iPhone에서 WorkPass를 열면 보여요.");
    expect(sentLine({ label: "내 iPhone", kind: "phone", browser: "safari", via: ["open"], missed: ["sms"] })).toBe("내 iPhone의 Safari에서 WorkPass를 열면 보여요. 문자는 보내지 못했어요.");
  });
});

describe("registering an approval device", () => {
  test("it is this device, approving in the browser it was registered in", () => {
    expect(whatIsRegistered(at(UA.iphoneSafari, { standalone: true }))).toBe("이 기기를 승인 기기로 등록해요.");
    expect(whatIsRegistered(at(UA.androidSamsung))).toContain("승인은 삼성 인터넷에서 해요.");
  });
});

describe("notifications on this browser (web/src/lib/push-notify.ts)", () => {
  const probe = (userAgent: string, over: Partial<{ standalone: boolean; touchMac: boolean; apis: boolean }> = {}) =>
    notifySupport({ userAgent, standalone: false, touchMac: false, apis: true, ...over });

  test("an iPhone or iPad in a Safari tab is led to the home screen; the app added there can", () => {
    expect(probe(UA.iphoneSafari, { apis: false })).toBe("home-screen");
    expect(probe(UA.iphoneSafari, { apis: true })).toBe("home-screen");
    expect(probe(UA.macSafari, { touchMac: true })).toBe("home-screen");
    expect(probe(UA.iphoneSafari, { standalone: true })).toBe("ok");
    expect(probe(UA.androidChrome)).toBe("ok");
    expect(probe(UA.androidChrome, { apis: false })).toBe("none");
  });

  test("what the device signs is what the server checks", () => {
    const subscription = { endpoint: "https://fcm.googleapis.com/fcm/send/abc:def", p256dh: "BA", auth: "AA" };
    expect(notificationsText("d1", "on", 1_700_000_000_000, subscription)).toBe(notificationsMessage("d1", "on", 1_700_000_000_000, subscription));
    expect(notificationsText("d1", "off", 5)).toBe(notificationsMessage("d1", "off", 5));
  });

  test("where to allow them again", () => {
    expect(platformOf(UA.iphoneSafari)).toBe("ios");
    expect(platformOf(UA.androidSamsung)).toBe("android");
    expect(platformOf(UA.macSafari)).toBe("mac-safari");
    expect(platformOf(UA.windowsChrome)).toBe("other");
  });
});

describe("a computer showing itself as a phone", () => {
  const seen = { userAgent: UA.iphoneSafari, touchPoints: 5, touchCallout: true, platform: "iPhone", renderer: "Apple GPU" };
  const android = { userAgent: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/140.0.0.0 Mobile Safari/537.36", touchPoints: 5, touchCallout: false, platform: "Linux armv81", renderer: "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)" };

  test("real phones are taken at their word", () => {
    expect(pretendingPhone(seen)).toBeFalse();
    expect(pretendingPhone(android)).toBeFalse();
  });

  test("a browser's device emulation is not", () => {
    expect(pretendingPhone({ ...seen, touchCallout: false, platform: "MacIntel", renderer: "" })).toBeTrue();
    expect(pretendingPhone({ ...android, platform: "MacIntel" })).toBeTrue();
    expect(pretendingPhone({ ...android, renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11)" })).toBeTrue();
  });
});

describe("the installed app on a computer", () => {
  test("a computer is one, a phone is not, nor a large tablet asking for desktop sites", () => {
    expect(onComputer({ kind: "computer" }, "Win32", 0)).toBeTrue();
    expect(onComputer({ kind: "computer" }, "MacIntel", 0)).toBeTrue();
    expect(onComputer({ kind: "computer" }, "Linux x86_64", 5)).toBeTrue();
    expect(onComputer({ kind: "phone" }, "iPhone", 5)).toBeFalse();
    expect(onComputer({ kind: "computer" }, "Linux aarch64", 10)).toBeFalse();
  });
});
