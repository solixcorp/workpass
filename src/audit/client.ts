import { deviceDetails } from "../users/device";

const BROWSERS = {
  safari: ["Safari", /Version\/([\d.]+)/], chrome: ["Chrome", /(?:CriOS|Chrome)\/([\d.]+)/],
  firefox: ["Firefox", /(?:FxiOS|Firefox)\/([\d.]+)/], edge: ["Edge", /(?:EdgiOS|EdgA|Edg)\/([\d.]+)/],
  samsung: ["Samsung Internet", /SamsungBrowser\/([\d.]+)/], whale: ["Whale", /Whale\/([\d.]+)/],
  opera: ["Opera", /(?:OPR|OPT|OPiOS)\/([\d.]+)/], kakaotalk: ["카카오톡", /KAKAOTALK[ /]([\d.]+)/i],
  naver: ["네이버 앱", /NAVER\(inapp;[^)]*;\s*([\d.]+)\)/i], line: ["LINE", /\bLine\/([\d.]+)/],
  instagram: ["Instagram", /Instagram[ /]([\d.]+)/], facebook: ["Facebook", /FBAV\/([\d.]+)/],
} as const;
const SYSTEMS = { ios: "iOS", ipados: "iPadOS", android: "Android", windows: "Windows", macos: "macOS", chromeos: "ChromeOS", linux: "Linux" } as const;

export interface AuditClient {
  browser: string | null;
  browserVersion: string | null;
  os: string | null;
  osVersion: string | null;
  kind: ReturnType<typeof deviceDetails>["kind"] | null;
  inApp: boolean | null;
  userAgent: string | null;
}

export function auditClientOf(headers: Headers): AuditClient | null {
  const userAgent = headers.get("user-agent")?.replace(/[\p{Cc}\p{Cf}]/gu, "").trim();
  if (!userAgent) return null;
  const { os, browser, kind, inApp } = deviceDetails(userAgent);
  const webview = /; wv\)/.test(userAgent) || (os === "ios" || os === "ipados") && !browser && /AppleWebKit\//.test(userAgent);
  const [browserName, browserPattern] = browser ? BROWSERS[browser] : [null, null];
  // UA reduction freezes these OS fields; mapped Windows releases would also be guesses.
  const version = os === "ios" || os === "ipados" ? /(?:CPU (?:iPhone )?OS|iPhone OS) ([\d_]+)/.exec(userAgent)?.[1]?.replaceAll("_", ".")
    : os === "macos" && !/Mac OS X 10[_.]15[_.]7\b/.test(userAgent) ? /Mac OS X ([\d_.]+)/.exec(userAgent)?.[1]?.replaceAll("_", ".")
    : os === "android" && !/Android 10; K\)/.test(userAgent) ? /Android ([\d.]+)/.exec(userAgent)?.[1]
    : os === "windows" ? /Windows NT ([5-6]\.\d+)\b/.exec(userAgent)?.[1]
    : null;
  const rawVersion = validVersion(browserPattern?.exec(userAgent)?.[1]);
  const browserVersion = rawVersion?.endsWith(".0.0.0") ? rawVersion.split(".")[0] : rawVersion;
  return {
    browser: browserName,
    browserVersion,
    os: os ? SYSTEMS[os] : /(?:OpenHarmony|HarmonyOS)/i.test(userAgent) ? "HarmonyOS" : null,
    osVersion: validVersion(version),
    kind: os || /Tablet|PlayBook|Silk\/|Mobi|Windows Phone/.test(userAgent) ? kind : null,
    inApp: browser || webview ? inApp || webview : null,
    userAgent: userAgent.slice(0, 300),
  };
}

const validVersion = (value: string | null | undefined) => value && /^\d{1,6}(?:\.\d{1,6}){0,4}$/.test(value) ? value : null;

