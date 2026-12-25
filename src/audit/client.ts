import { deviceDetails } from "../users/device";
import { browserVersion, hintOf, iosVersion, requestDevice, validVersion } from "../users/device-model";

const SYSTEMS = { ios: "iOS", ipados: "iPadOS", android: "Android", windows: "Windows", macos: "macOS", chromeos: "ChromeOS", linux: "Linux" } as const;

export interface AuditClient {
  /** The device by its model, as closely as it is known (src/users/device-model.ts). */
  model?: string | null;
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
  const hint = hintOf(headers);
  const { os, browser, kind, inApp } = deviceDetails(userAgent, { touchPoints: hint.touch });
  const webview = /; wv\)/.test(userAgent) || (os === "ios" || os === "ipados") && !browser && /AppleWebKit\//.test(userAgent);
  const ios = iosVersion(userAgent);
  const named = browserVersion(userAgent, browser);
  // The User-Agent freezes these fields; Chromium gives the real ones, where Windows counts its own way (13 and up is 11).
  const version = os === "ios" || os === "ipados" ? (ios.sure ? ios.version : null)
    : os === "windows" && hint.system ? (Number.parseInt(hint.system, 10) >= 13 ? "11" : "10")
    : (os === "macos" || os === "android" || os === "chromeos") && hint.system ? hint.system.replace(/(?:\.0)+$/, "")
    : os === "macos" && !/Mac OS X 10[_.]15[_.]7\b/.test(userAgent) ? /Mac OS X ([\d_.]+)/.exec(userAgent)?.[1]?.replaceAll("_", ".")
    : os === "android" && !/Android 10; K\)/.test(userAgent) ? /Android ([\d.]+)/.exec(userAgent)?.[1]
    : os === "windows" ? /Windows NT ([5-6]\.\d+)\b/.exec(userAgent)?.[1]
    : null;
  return {
    model: requestDevice(headers).model,
    browser: named?.name ?? null,
    browserVersion: named?.version ?? null,
    os: os ? SYSTEMS[os] : /(?:OpenHarmony|HarmonyOS)/i.test(userAgent) ? "HarmonyOS" : null,
    osVersion: validVersion(version),
    kind: os || /Tablet|PlayBook|Silk\/|Mobi|Windows Phone/.test(userAgent) ? kind : null,
    inApp: browser || webview ? inApp || webview : null,
    userAgent: userAgent.slice(0, 300),
  };
}
