/**
 * What a device is called in the records and lists: "Galaxy S24 Ultra · Chrome 138", "MacBook Air 13 (M3) · Safari 18.2".
 *
 * The User-Agent alone says little: every iPhone is "iPhone", every Mac "Intel Mac OS X 10_15_7". The pages add what
 * the browser tells them (web/src/lib/device-hint.ts) in a cookie of our own: the model where the browser gives it
 * (Chromium on Android), and the screen and graphics chip, which tell most Macs and narrow an iPhone down.
 * Safari never names the iPhone. Several models share a screen, so it stays "iPhone 14 Pro/15/16 중 하나" until its owner
 * picks the one in their hand (registering it as an approval device).
 *
 * All of it is said by the client, like the User-Agent: it names a device for people to read and decides nothing.
 */

import { deviceDetails, type DeviceBrowser } from "./device";

export const DEVICE_COOKIE = "workpass_device";

export interface DeviceHint {
  /** The model Chromium gives (navigator.userAgentData): "SM-S928N", "Pixel 9". */
  model?: string;
  /** The system version Chromium gives; the one in the User-Agent is frozen. */
  system?: string;
  /** The screen in CSS pixels, the short side first, and its pixel ratio. */
  screen?: [short: number, long: number, ratio: number];
  touch?: number;
  /** The graphics chip of a Mac: "M3", "M4 Pro", "Intel". */
  chip?: string;
  /** The iPhone or iPad its owner picked. */
  picked?: string;
}

type Phone = readonly [name: string, firstIos: number, lastIos?: number];

/** iPhones by screen (points, short side first, and pixel ratio), with the first and last iOS that runs on them. */
export const IPHONES: Readonly<Record<string, readonly Phone[]>> = {
  "320x568@2": [["iPhone SE (1세대)", 9, 15]],
  "375x667@2": [["iPhone 7", 10, 15], ["iPhone 8", 11, 16], ["iPhone SE (2세대)", 13], ["iPhone SE (3세대)", 15]],
  "414x736@3": [["iPhone 7 Plus", 10, 15], ["iPhone 8 Plus", 11, 16]],
  "375x812@3": [["iPhone X", 11, 16], ["iPhone XS", 12, 18], ["iPhone 11 Pro", 13], ["iPhone 12 mini", 14], ["iPhone 13 mini", 15]],
  "414x896@2": [["iPhone XR", 12, 18], ["iPhone 11", 13]],
  "414x896@3": [["iPhone XS Max", 12, 18], ["iPhone 11 Pro Max", 13]],
  "390x844@3": [["iPhone 12", 14], ["iPhone 12 Pro", 14], ["iPhone 13", 15], ["iPhone 13 Pro", 15], ["iPhone 14", 16], ["iPhone 16e", 18], ["iPhone 17e", 26]],
  "428x926@3": [["iPhone 12 Pro Max", 14], ["iPhone 13 Pro Max", 15], ["iPhone 14 Plus", 16]],
  "393x852@3": [["iPhone 14 Pro", 16], ["iPhone 15", 17], ["iPhone 15 Pro", 17], ["iPhone 16", 18]],
  "430x932@3": [["iPhone 14 Pro Max", 16], ["iPhone 15 Plus", 17], ["iPhone 15 Pro Max", 17], ["iPhone 16 Plus", 18]],
  "402x874@3": [["iPhone 16 Pro", 18], ["iPhone 17", 26], ["iPhone 17 Pro", 26], ["iPhone 18 Pro", 27]],
  "420x912@3": [["iPhone Air", 26]],
  "440x956@3": [["iPhone 16 Pro Max", 18], ["iPhone 17 Pro Max", 26], ["iPhone 18 Pro Max", 27]],
};

const IPADS: Readonly<Record<string, string>> = {
  "744x1133": "iPad mini", "768x1024": "iPad", "810x1080": "iPad 10.2", "820x1180": "iPad·iPad Air 11", "834x1112": "iPad Air·Pro 10.5",
  "834x1194": "iPad Pro 11", "834x1210": "iPad Pro 11", "1024x1366": "iPad Pro 12.9·Air 13", "1032x1376": "iPad Pro 13",
};

/** Every iPhone, newest first, for its owner to pick from when the screen says nothing (an enlarged display). */
export const IPHONE_NAMES: readonly string[] = [
  "iPhone 18 Pro Max", "iPhone 18 Pro", "iPhone 17 Pro Max", "iPhone 17 Pro", "iPhone 17", "iPhone 17e", "iPhone Air",
  "iPhone 16 Pro Max", "iPhone 16 Pro", "iPhone 16 Plus", "iPhone 16", "iPhone 16e", "iPhone 15 Pro Max", "iPhone 15 Pro", "iPhone 15 Plus", "iPhone 15",
  "iPhone 14 Pro Max", "iPhone 14 Pro", "iPhone 14 Plus", "iPhone 14", "iPhone 13 Pro Max", "iPhone 13 Pro", "iPhone 13", "iPhone 13 mini",
  "iPhone 12 Pro Max", "iPhone 12 Pro", "iPhone 12", "iPhone 12 mini", "iPhone 11 Pro Max", "iPhone 11 Pro", "iPhone 11",
  "iPhone XS Max", "iPhone XS", "iPhone XR", "iPhone X", "iPhone SE (3세대)", "iPhone SE (2세대)", "iPhone SE (1세대)",
  "iPhone 8 Plus", "iPhone 8", "iPhone 7 Plus", "iPhone 7",
];

/** Samsung's model numbers without the letter for the country: "SM-S928N" is an S928. */
const GALAXY: Readonly<Record<string, string>> = {
  S948: "S26 Ultra", S947: "S26+", S942: "S26", S938: "S25 Ultra", S937: "S25 Edge", S936: "S25+", S931: "S25", S731: "S25 FE",
  S928: "S24 Ultra", S926: "S24+", S921: "S24", S721: "S24 FE", S918: "S23 Ultra", S916: "S23+", S911: "S23", S711: "S23 FE",
  S908: "S22 Ultra", S906: "S22+", S901: "S22", G998: "S21 Ultra", G996: "S21+", G991: "S21", G990: "S21 FE",
  G988: "S20 Ultra", G986: "S20+", G985: "S20+", G981: "S20", G980: "S20", G781: "S20 FE", G780: "S20 FE",
  G977: "S10 5G", G975: "S10+", G973: "S10", G970: "S10e", N986: "Note20 Ultra", N985: "Note20 Ultra", N981: "Note20", N980: "Note20",
  N976: "Note10+", N975: "Note10+", N971: "Note10", N970: "Note10",
  F966: "Z Fold7", F956: "Z Fold6", F946: "Z Fold5", F936: "Z Fold4", F926: "Z Fold3", F916: "Z Fold2",
  F766: "Z Flip7", F761: "Z Flip7 FE", F741: "Z Flip6", F731: "Z Flip5", F721: "Z Flip4", F711: "Z Flip3", F707: "Z Flip 5G", F700: "Z Flip",
  A566: "A56", A556: "A55", A546: "A54", A536: "A53", A528: "A52s", A526: "A52", A525: "A52", A516: "A51", A515: "A51",
  A366: "A36", A356: "A35", A346: "A34", A336: "A33", A326: "A32", A325: "A32", A315: "A31", A266: "A26", A256: "A25", A245: "A24", A236: "A23", A235: "A23",
  A217: "A21s", A176: "A17", A175: "A17", A166: "A16", A165: "A16", A156: "A15", A155: "A15", A136: "A13", A135: "A13", A125: "A12",
  A908: "A90", A716: "A71", A715: "A71", A426: "A42",
  X920: "Tab S10 Ultra", X926: "Tab S10 Ultra", X820: "Tab S10+", X826: "Tab S10+", X910: "Tab S9 Ultra", X916: "Tab S9 Ultra", X810: "Tab S9+", X816: "Tab S9+",
  X710: "Tab S9", X716: "Tab S9", X900: "Tab S8 Ultra", X906: "Tab S8 Ultra", X800: "Tab S8+", X806: "Tab S8+", X700: "Tab S8", X706: "Tab S8",
  T870: "Tab S7", T875: "Tab S7", T970: "Tab S7+", T976: "Tab S7+", X210: "Tab A9+", X216: "Tab A9+", X110: "Tab A9", X115: "Tab A9",
};

/** The built-in screens of Macs at every size macOS offers for them. A Mac on another monitor matches none. */
export const MACS: ReadonlyArray<readonly [name: string, screens: readonly string[], fits: RegExp]> = [
  ["MacBook Air 13", ["956x1470", "832x1280", "1112x1710"], /^M\d+$/],
  ["MacBook Air 15", ["932x1440", "1107x1710", "1243x1920"], /^M\d+$/],
  ["MacBook Pro 14", ["982x1512", "1169x1800", "878x1352", "745x1147"], /^M\d+(?: Pro| Max)?$/],
  ["MacBook Pro 16", ["1117x1728", "1329x2056", "967x1496", "848x1312", "755x1168"], /^M\d+ (?:Pro|Max)$/],
  ["MacBook Neo", ["881x1408", "1024x1637", "753x1204"], /^A\d+/],
  ["iMac 24", ["1260x2240"], /^M\d+$/],
];

const BROWSERS: Record<DeviceBrowser, readonly [name: string, version: RegExp]> = {
  safari: ["Safari", /Version\/([\d.]+)/], chrome: ["Chrome", /(?:CriOS|Chrome)\/([\d.]+)/],
  firefox: ["Firefox", /(?:FxiOS|Firefox)\/([\d.]+)/], edge: ["Edge", /(?:EdgiOS|EdgA|Edg)\/([\d.]+)/],
  samsung: ["Samsung Internet", /SamsungBrowser\/([\d.]+)/], whale: ["Whale", /Whale\/([\d.]+)/],
  opera: ["Opera", /(?:OPR|OPT|OPiOS)\/([\d.]+)/], kakaotalk: ["카카오톡", /KAKAOTALK[ /]([\d.]+)/i],
  naver: ["네이버 앱", /NAVER\(inapp;[^)]*;\s*([\d.]+)\)/i], line: ["LINE", /\bLine\/([\d.]+)/],
  instagram: ["Instagram", /Instagram[ /]([\d.]+)/], facebook: ["Facebook", /FBAV\/([\d.]+)/],
};

export const validVersion = (value: string | null | undefined): string | null => (value && /^\d{1,6}(?:\.\d{1,6}){0,4}$/.test(value) ? value : null);

/** The browser and its version, without the zeros Chromium freezes: "138", not "138.0.0.0". */
export function browserVersion(userAgent: string, browser: DeviceBrowser | null): { name: string; version: string | null } | null {
  if (!browser) return null;
  const [name, pattern] = BROWSERS[browser];
  return { name, version: validVersion(pattern.exec(userAgent)?.[1])?.replace(/(?:\.0)+$/, "") ?? null };
}

const word = (value: unknown): string | undefined =>
  typeof value === "string" && /^[\p{L}\p{N} ().,+\-_/·]{1,40}$/u.test(value.trim()) ? value.trim() : undefined;
const whole = (value: unknown, max: number): value is number => typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= max;

export function encodeHint(hint: DeviceHint): string {
  return encodeURIComponent(JSON.stringify(hint));
}

/** Reads the hint, field by field: what does not look like one is left out. */
export function parseHint(raw: string | null | undefined): DeviceHint {
  if (!raw || raw.length > 1200) return {};
  let value: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(decodeURIComponent(raw));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    value = parsed as Record<string, unknown>;
  } catch {
    return {};
  }
  const hint: DeviceHint = {};
  const model = word(value.model);
  if (model && model !== "K") hint.model = model;
  const system = typeof value.system === "string" ? validVersion(value.system) : null;
  if (system) hint.system = system;
  if (Array.isArray(value.screen) && value.screen.length === 3 && whole(value.screen[0], 10_000) && whole(value.screen[1], 10_000)
    && typeof value.screen[2] === "number" && value.screen[2] > 0 && value.screen[2] <= 10) hint.screen = value.screen as [number, number, number];
  if (whole(value.touch, 64)) hint.touch = value.touch;
  if (typeof value.chip === "string" && /^(?:Intel|[MA]\d{1,2}(?: (?:Pro|Max|Ultra))?)$/.test(value.chip)) hint.chip = value.chip;
  if (typeof value.picked === "string" && IPHONE_NAMES.includes(value.picked)) hint.picked = value.picked;
  return hint;
}

export function hintOf(headers: { get(name: string): string | null }): DeviceHint {
  const cookie = headers.get("cookie");
  return parseHint(cookie && new RegExp(`(?:^|;\\s*)${DEVICE_COOKIE}=([^;]*)`).exec(cookie)?.[1]);
}

/** The chip in a WebGL renderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, …)". Firefox and Safari give none that is true. */
export function chipOf(renderer: string): string | undefined {
  if (/or similar/i.test(renderer)) return undefined;
  return /Apple ([MA]\d{1,2}(?: (?:Pro|Max|Ultra))?)\b/.exec(renderer)?.[1] ?? (/\bIntel\b/.test(renderer) ? "Intel" : undefined);
}

/**
 * The version of iOS, and whether it is the real one. Safari 26 and later says "iPhone OS 18_x" for good; its own
 * version is the system's. Another browser on iOS that says 18 may be any later one.
 */
export function iosVersion(userAgent: string): { version: string | null; sure: boolean } {
  const system = validVersion(/(?:CPU (?:iPhone )?OS|iPhone OS) ([\d_]+)/.exec(userAgent)?.[1]?.replaceAll("_", "."));
  const safari = validVersion(/Version\/([\d.]+)/.exec(userAgent)?.[1]);
  if (safari && Number.parseInt(safari, 10) >= 26) return { version: safari, sure: true };
  return { version: system, sure: system !== null && (safari !== null || Number.parseInt(system, 10) !== 18) };
}

/** The iPhones it can be, by its screen and system. Empty when the screen is no iPhone's own (an enlarged display). */
export function iphoneCandidates(userAgent: string, hint: DeviceHint): string[] {
  if (!hint.screen) return [];
  const [short, long, ratio] = hint.screen;
  const { version, sure } = iosVersion(userAgent);
  const major = version ? Number.parseInt(version, 10) : null;
  return (IPHONES[`${short}x${long}@${ratio}`] ?? [])
    .filter(([, first, last]) => major === null || ((!sure || first <= major) && (last === undefined || last >= major)))
    .map(([name]) => name);
}

export function oneOf(names: string[]): string {
  if (names.length === 1) return names[0]!;
  const short = names.map((name) => name.replace("iPhone ", ""));
  return `iPhone ${short.length > 4 ? `${short[0]}~${short.at(-1)}` : short.join("/")} 중 하나`;
}

function galaxy(model: string): string | null {
  const number = /^SM-([A-Z]\d{3})/.exec(model)?.[1];
  if (!number) return null;
  return GALAXY[number] ? `Galaxy ${GALAXY[number]}` : `Galaxy (${model})`;
}

/** The device by its model, as closely as it is known: "Galaxy S24 Ultra", "MacBook Air 13 (M3)", "Windows 11 PC". */
export function deviceModel(userAgent: string | null | undefined, hint: DeviceHint = {}): string {
  const ua = userAgent ?? "";
  const { os, kind } = deviceDetails(ua, { touchPoints: hint.touch });
  const screen = hint.screen ? `${hint.screen[0]}x${hint.screen[1]}` : "";
  switch (os) {
    case "ios": {
      if (/iPod/.test(ua)) return "iPod touch";
      if (hint.picked) return hint.picked;
      const names = iphoneCandidates(ua, hint);
      return names.length ? oneOf(names) : "iPhone";
    }
    case "ipados":
      return IPADS[screen] ?? "iPad";
    case "android": {
      const model = hint.model ?? word(/Android [\d.]+; (?:[a-z]{2}[-_][A-Za-z]{2}; )?([^;)]+?)(?: Build\/[^;)]*)?(?:; wv)?\)/.exec(ua)?.[1]);
      if (model && model !== "K" && !/^(?:Mobile|Tablet|rv:)/.test(model)) return galaxy(model) ?? model;
      return kind === "tablet" ? "Android 태블릿" : "Android 휴대폰";
    }
    case "macos": {
      const { chip } = hint;
      const old = ["900x1440", "1050x1680", "800x1280"].includes(screen);
      const name = MACS.find(([, screens, fits]) => screens.includes(screen) && (!chip || fits.test(chip)))?.[0]
        ?? (old && chip === "M1" ? "MacBook Air·Pro 13" : old && chip === "M2" ? "MacBook Pro 13" : "Mac");
      return chip ? `${name} (${chip})` : name;
    }
    case "windows": {
      const major = hint.system ? Number.parseInt(hint.system, 10) : 0;
      return major >= 13 ? "Windows 11 PC" : major >= 1 ? "Windows 10 PC" : "Windows PC";
    }
    case "chromeos": return "Chromebook";
    case "linux": return "Linux PC";
    default: return /OpenHarmony|HarmonyOS/i.test(ua) ? "HarmonyOS 기기" : "알 수 없는 기기";
  }
}

/** "MacBook Air 13 (M3) · Chrome 138". `model` is what was kept with the record, or nothing for one from before. */
export function deviceLabel(userAgent: string | null | undefined, model?: string | null): string {
  const ua = userAgent ?? "";
  const { browser, os } = deviceDetails(ua);
  const found = browserVersion(ua, browser);
  const name = found ? [found.name, found.version].filter(Boolean).join(" ") : /AppleWebKit\//.test(ua) && (os === "ios" || os === "macos" || os === "ipados") ? "앱 내 브라우저" : "";
  return [model || deviceModel(ua), name].filter(Boolean).join(" · ");
}

/** The same for a request that is here: with the hint its browser sent. */
export function requestDevice(headers: { get(name: string): string | null }): { model: string; label: string } {
  const userAgent = headers.get("user-agent");
  const model = deviceModel(userAgent, hintOf(headers));
  return { model, label: deviceLabel(userAgent, model) };
}
