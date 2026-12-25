/**
 * A short, readable device description from a User-Agent. Best effort; unknown stays unknown.
 *
 * Labels are compared between sign-ins (src/users/login-history.ts), so a User-Agent that already
 * reads as something keeps reading the same. The later checks only name what used to stay unknown:
 * apps that open the sign-in in their own browser on an iPhone or a Mac and leave out "Safari/"
 * (KakaoTalk, the NAVER app, LINE and any other WKWebView), and HarmonyOS.
 */
export function describeDevice(userAgent: string | null | undefined): { os: string; browser: string; label: string } {
  const ua = userAgent ?? "";
  const os = /Windows/i.test(ua) ? "Windows"
    : /iPhone|iPad|iPod/i.test(ua) ? "iOS"
    : /Android/i.test(ua) ? "Android"
    : /Mac OS X|Macintosh/i.test(ua) ? "Mac OS X"
    : /Linux|X11/i.test(ua) ? "Linux"
    : /OpenHarmony|HarmonyOS/i.test(ua) ? "HarmonyOS"
    : "알 수 없는 기기";
  const browser = /Edg\//.test(ua) ? "Edge"
    : /OPR\/|Opera/.test(ua) ? "Opera"
    : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\//.test(ua) ? "Chrome"
    : /Safari\//.test(ua) ? "Safari"
    : /KAKAOTALK/i.test(ua) ? "카카오톡"
    : /NAVER\(inapp/i.test(ua) ? "네이버 앱"
    : /\bLine\//.test(ua) ? "LINE"
    : /AppleWebKit\//.test(ua) && (os === "iOS" || os === "Mac OS X") ? "앱 내 브라우저"
    : "";
  return { os, browser, label: browser ? `${os} ${browser}` : os };
}

/** What an approval device is (src/mfa/device-kind.ts). Ids, not words: the pages name them. */
export type DeviceKind = "phone" | "tablet" | "computer";
export type DeviceOs = "ios" | "ipados" | "android" | "windows" | "macos" | "chromeos" | "linux";
export type DeviceBrowser =
  | "safari" | "chrome" | "firefox" | "edge" | "samsung" | "whale" | "opera"
  | "kakaotalk" | "naver" | "line" | "instagram" | "facebook";

export interface DeviceDetails {
  kind: DeviceKind;
  os: DeviceOs | null;
  /** Null when the browser cannot be told (a WKWebView of an app not listed here). */
  browser: DeviceBrowser | null;
  /** A browser inside another app: its storage is the app's own. */
  inApp: boolean;
}

const IN_APP: ReadonlyArray<readonly [RegExp, DeviceBrowser]> = [
  [/KAKAOTALK/i, "kakaotalk"], [/NAVER\(inapp/i, "naver"], [/\bLine\//, "line"], [/Instagram/, "instagram"], [/FBAN\/|FBAV\/|FB_IAB/, "facebook"],
];
// Order matters: each of these also says "Chrome/" or "Safari/".
const BROWSERS: ReadonlyArray<readonly [RegExp, DeviceBrowser]> = [
  [/SamsungBrowser\//, "samsung"], [/Whale\//, "whale"], [/EdgiOS\/|EdgA\/|Edg\//, "edge"], [/OPR\/|OPT\/|OPiOS\//, "opera"],
  [/FxiOS\/|Firefox\//, "firefox"], [/CriOS\/|Chrome\//, "chrome"], [/Safari\//, "safari"],
];

/**
 * The kind, system and browser of a device, from its User-Agent. An iPad says it is a Mac; `touchPoints`
 * (navigator.maxTouchPoints, which a Mac reports as 0) tells them apart. Both come from the device's holder and
 * can be faked by them: what follows from this is a rule of use, not a protection.
 */
export function deviceDetails(userAgent: string | null | undefined, hints: { touchPoints?: number } = {}): DeviceDetails {
  const ua = userAgent ?? "";
  const touchMac = /Macintosh/.test(ua) && !/iPhone|iPad|iPod/.test(ua) && (hints.touchPoints ?? 0) > 1;
  const os: DeviceOs | null = /iPad/.test(ua) || touchMac ? "ipados"
    : /iPhone|iPod/.test(ua) ? "ios"
    : /Android/.test(ua) ? "android"
    : /CrOS/.test(ua) ? "chromeos"
    : /Windows/.test(ua) ? "windows"
    : /Macintosh|Mac OS X/.test(ua) ? "macos"
    : /Linux|X11/.test(ua) ? "linux"
    : null;
  const kind: DeviceKind = os === "ipados" ? "tablet"
    : os === "ios" ? "phone"
    : os === "android" ? (/Mobile/.test(ua) ? "phone" : "tablet")
    : /Tablet|PlayBook|Silk\//.test(ua) ? "tablet"
    : /Mobi|Windows Phone/.test(ua) ? "phone"
    : "computer";
  const app = IN_APP.find(([pattern]) => pattern.test(ua))?.[1] ?? null;
  const browser = app ?? BROWSERS.find(([pattern]) => pattern.test(ua))?.[1] ?? null;
  return { kind, os, browser, inApp: app !== null };
}
