/**
 * Only a phone or a tablet approves (an owner's rule): it is what the person carries, and a request that shows its
 * number on a computer screen is pressed on another device. The kind is taken from the enrolling browser's
 * User-Agent (src/users/device.ts), and the answer must come from a browser that says it is a phone or a tablet as
 * well. The account's own holder can fake either; this is a rule of use. What keeps others out is still the device's
 * key and the number seen on the other screen.
 *
 * A browser's own device emulation (a computer showing itself as a phone) is seen through by what it sends besides
 * the User-Agent (`pretending`), here and in the page (web/src/lib/approval-place.ts). Somebody who writes their own
 * requests can still leave that out: a web page cannot prove what it runs on.
 *
 * A device enrolled before the kind was kept has none stored: until it shows itself (POST
 * /api/mfa/push/devices/:id/details) its name decides, the same way here and in SQL. Unknown counts as a computer.
 */

import type { DeviceKind } from "../users/device";
import { deviceDetails } from "../users/device";

export type { DeviceKind } from "../users/device";

const TABLET_WORDS = ["ipad", "태블릿", "tablet", "갤럭시탭", "갤럭시 탭", "galaxy tab"] as const;
const PHONE_WORDS = ["iphone", "ios", "android", "휴대폰", "핸드폰", "휴대전화", "스마트폰", "폰", "phone", "mobile", "모바일", "갤럭시", "galaxy"] as const;

export function kindFromLabel(label: string): DeviceKind {
  const lower = label.toLowerCase();
  if (TABLET_WORDS.some((word) => lower.includes(word))) return "tablet";
  if (PHONE_WORDS.some((word) => lower.includes(word))) return "phone";
  return "computer";
}

const anyOf = (words: readonly string[]) => words.map((word) => `lower(mfa_push_devices.label) LIKE '%${word}%'`).join(" OR ");

/** The kind of a row of mfa_push_devices in SQL, exactly as `kindOf` reads it. */
export const KIND_SQL = `COALESCE(mfa_push_devices.device_kind, CASE WHEN ${anyOf(TABLET_WORDS)} THEN 'tablet' WHEN ${anyOf(PHONE_WORDS)} THEN 'phone' ELSE 'computer' END)`;

/** A device that may approve. */
export const USABLE_SQL = `${KIND_SQL} IN ('phone', 'tablet')`;

export function kindOf(row: { device_kind: string | null; label: string }): DeviceKind {
  return row.device_kind === "phone" || row.device_kind === "tablet" || row.device_kind === "computer" ? row.device_kind : kindFromLabel(row.label);
}

export const usable = (kind: DeviceKind): boolean => kind === "phone" || kind === "tablet";

/** The answering browser: `mac` may be an iPad, which only a device enrolled as a tablet is taken to be. */
export type Answering = "phone" | "tablet" | "mac" | "computer";

/**
 * Whether the request's client hints give its User-Agent away. Chromium sends them (on HTTPS), WebKit never does: an
 * iPhone or iPad that sends one is Chromium on a computer. On Android they name Android.
 */
export function pretending(headers: { get(name: string): string | null }): boolean {
  const userAgent = headers.get("user-agent") ?? "";
  const platform = headers.get("sec-ch-ua-platform");
  if (/iPhone|iPad|iPod/.test(userAgent)) return platform !== null || headers.get("sec-ch-ua") !== null;
  // An iPad says it is a Mac; a Mac that runs Chromium is a computer whatever else it says.
  if (/Macintosh/.test(userAgent)) return platform !== null;
  if (/Android/.test(userAgent)) return platform !== null && platform !== '"Android"';
  return false;
}

export function answeringFrom(headers: { get(name: string): string | null }): Answering {
  if (pretending(headers)) return "computer";
  const userAgent = headers.get("user-agent");
  const details = deviceDetails(userAgent);
  if (details.kind !== "computer") return details.kind;
  return details.os === "macos" ? "mac" : "computer";
}

/** Whether `device` may approve from `answering`, as the deciding statements require it (`MAY_APPROVE_SQL`). */
export function mayApprove(device: DeviceKind, answering: Answering): boolean {
  return usable(device) && (answering === "phone" || answering === "tablet" || (answering === "mac" && device === "tablet"));
}

/** The same in SQL, for a statement over mfa_push_devices; `parameter` is where the answering browser is bound. */
export const mayApproveSql = (parameter: string): string =>
  `(${USABLE_SQL} AND (${parameter} IN ('phone', 'tablet') OR (${parameter} = 'mac' AND ${KIND_SQL} = 'tablet')))`;
