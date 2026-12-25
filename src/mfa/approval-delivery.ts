/**
 * Telling the approval devices that a request waits for them: a sign-in push (POST /api/mfa/push/challenges) or an
 * app's CIBA request. Only phones and tablets approve (src/mfa/device-kind.ts), so only they are told: by
 * a notification where they have them on, which takes the place of the one before it. A text goes to the person's
 * verified number only when no phone of theirs has notifications, or when none could be handed to its push service.
 * One with neither shows the request when WorkPass is open there. A computer is told nothing: there is nothing to
 * press on it.
 *
 * Nothing sent carries the number to tap, and nothing sent can approve: that stays the device's signature of the
 * number seen on the other screen. Everything here is best effort, after the response, and never changes the
 * request. What the person is told about it (the `Delivery` list) claims only what was accepted for sending, and is
 * corrected once a provider says otherwise.
 */

import { afterResponse } from "../audit/request-context";
import type { Env } from "../env";
import { budgetsSpent, consumeBudgets, type BudgetLimit } from "../security/rate-budget";
import { organizationName } from "../settings/registry";
import { sendSms, smsAvailable } from "../sms/provider";
import type { DeviceBrowser } from "../users/device";
import { requestDevice } from "../users/device-model";
import { oneLine } from "../users/where";
import { kindOf, USABLE_SQL, type DeviceKind } from "./device-kind";
import { sendWebPush, vapidKeys, type PushResult } from "./web-push";

export type { DeviceKind } from "./device-kind";
export type Via = "sms" | "push" | "open";
export type Channel = Exclude<Via, "open">;

/** One approval device and how it is told. Its name and browser only: no device id, endpoint or phone number. */
export interface Delivery {
  label: string;
  kind: DeviceKind;
  browser?: DeviceBrowser | null;
  /** WorkPass added to an iPhone's home screen, which keeps its own storage. */
  standalone?: boolean;
  via: Via[];
  /** Meant to be told this way, but it was not: over the limit, or the provider failed. */
  missed?: Channel[];
}

/** The page a text leads to: the requests waiting for an answer, sign-ins and apps alike (web/src/router.tsx). */
export const APPROVALS_PATH = "/a";
const SMS_BYTES = 90;
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** Someone who knows the password, or an app, must not be able to make the phone ring on and on. */
export const SMS_BUDGET = { minute: 1, hour: 5, day: 10 } as const;
/** Notifications cost the person less; they have a looser limit of their own. */
export const PUSH_BUDGET = { minute: 6, hour: 40, day: 120 } as const;
/** Sign-in requests one account may start: past it the method stays on the screen, dimmed, with the reason. */
export const REQUEST_BUDGET = { tenMinutes: 5, day: 30 } as const;

function budget(name: string, userId: string, limits: { minute: number; hour: number; day: number }): BudgetLimit[] {
  return [
    [`approval_${name}:m:${userId}`, limits.minute, MINUTE],
    [`approval_${name}:h:${userId}`, limits.hour, HOUR],
    [`approval_${name}:d:${userId}`, limits.day, DAY],
  ];
}

const requestBudget = (userId: string): BudgetLimit[] => [
  [`approval_request:10m:${userId}`, REQUEST_BUDGET.tenMinutes, 10 * MINUTE],
  [`approval_request:d:${userId}`, REQUEST_BUDGET.day, DAY],
];

/** Counts one message against the person's budget. A counter that cannot be read sends nothing. */
export async function withinBudget(env: Env, channel: Channel, userId: string): Promise<boolean> {
  const result = await consumeBudgets(env, channel === "sms" ? budget("sms", userId, SMS_BUDGET) : budget("push", userId, PUSH_BUDGET));
  return result?.allowed === true;
}

/** Counts one sign-in request. Seconds to wait when it is over the limit (or the counter cannot be read), else 0. */
export async function takeRequest(env: Env, userId: string): Promise<number> {
  const result = await consumeBudgets(env, requestBudget(userId));
  if (!result) return 60;
  return result.allowed ? 0 : result.retryAfter;
}

/** The same without counting: whether the method can be offered now. */
export async function requestsLeft(env: Env, userId: string): Promise<number> {
  const result = await budgetsSpent(env, requestBudget(userId));
  return result === null ? 0 : result.spent ? result.retryAfter : 0;
}

/** Bytes in EUC-KR, the way the Korean providers count an SMS: ASCII one, anything else two. */
export function smsBytes(text: string): number {
  let bytes = 0;
  for (const character of text) bytes += character.codePointAt(0)! < 0x80 ? 1 : 2;
  return bytes;
}

/**
 * The text a phone gets, without the number to tap, within one SMS (90 bytes). The organisation's name is cut to
 * fit; when the address alone leaves no room, it is left out. The link opens the phone's default browser on the
 * page of waiting requests, which approves there or says where it can be approved (web/src/lib/approval-place.ts).
 */
export function approvalText(env: Pick<Env, "AUTH_BASE_URL" | "ORGANIZATION_NAME">): string {
  const rest = `로그인 승인 요청\n본인 아니면 거절\n${new URL(env.AUTH_BASE_URL).origin}${APPROVALS_PATH}`;
  const room = SMS_BYTES - smsBytes(rest) - smsBytes("[] ");
  let name = "";
  for (const character of oneLine(organizationName(env as Env), 64)) {
    if (smsBytes(name + character) > room) break;
    name += character;
  }
  name = name.trimEnd();
  return name ? `[${name}] ${rest}` : rest;
}

/** What a notification says. Never the number, and nothing that approves. */
export interface ApprovalNotice {
  /** `test`: asks nothing (보안 > 승인 기기 > 테스트 알림 보내기). */
  kind: "sign_in" | "ciba" | "test";
  title: string;
  body: string;
  /** Where a tap on it leads, on this origin. */
  url: string;
}

const regions = (() => {
  try {
    return new Intl.DisplayNames(["ko"], { type: "region" });
  } catch {
    return null;
  }
})();

/** "Seoul, 대한민국": the city and the country of a request, as far as Cloudflare knows them. */
export function placeOf(geo: { city?: unknown; country?: unknown } | null | undefined): string {
  const city = typeof geo?.city === "string" ? oneLine(geo.city, 60) : "";
  const code = typeof geo?.country === "string" && /^[A-Z]{2}$/.test(geo.country) ? geo.country : "";
  let country = code;
  try {
    country = code ? regions?.of(code) ?? code : "";
  } catch {
    // An unknown code stays as it is.
  }
  return [city, country].filter(Boolean).join(", ");
}

export function signInNotice(request: Request): ApprovalNotice {
  const cf = (request as { cf?: unknown }).cf as { city?: unknown; country?: unknown } | undefined;
  const where = [requestDevice(request.headers).label, placeOf(cf)].filter(Boolean).join(" · ");
  return { kind: "sign_in", title: "로그인 승인 요청", body: `${where}\n본인이 아니면 거절하세요.`, url: APPROVALS_PATH };
}

export function cibaNotice(app: string, link: string): ApprovalNotice {
  return { kind: "ciba", title: `${app} 로그인 승인 요청`, body: "앱 화면에 보이는 숫자를 누르면 승인돼요. 본인이 아니면 거절하세요.", url: link };
}

/** Where the request lives: whether it still waits, and where its list is kept. */
export interface DeliveryTarget {
  /** Milliseconds since the epoch when it ends, or null when it no longer waits for an answer. */
  openUntil(): Promise<number | null>;
  record(list: Delivery[]): Promise<void>;
}

export function signInTarget(env: Env, challengeId: string): DeliveryTarget {
  return {
    openUntil: async () => {
      const row = await env.DB.prepare("SELECT expires_at FROM mfa_push_challenges WHERE id = ? AND status = 'pending'").bind(challengeId).first<{ expires_at: string }>();
      return row ? Date.parse(row.expires_at) : null;
    },
    record: async (list) => {
      await env.DB.prepare("UPDATE mfa_push_challenges SET deliveries = ? WHERE id = ?").bind(JSON.stringify(list), challengeId).run();
    },
  };
}

export function cibaTarget(env: Env, requestIdHash: string): DeliveryTarget {
  return {
    openUntil: async () => {
      const row = await env.DB.prepare("SELECT expires_at FROM oauth_ciba_requests WHERE auth_req_id_hash = ? AND status = 'pending'").bind(requestIdHash).first<{ expires_at: number }>();
      return row ? row.expires_at : null;
    },
    record: async (list) => {
      await env.DB.prepare("UPDATE oauth_ciba_requests SET deliveries = ? WHERE auth_req_id_hash = ?").bind(JSON.stringify(list), requestIdHash).run();
    },
  };
}

/** A stored list, as the pages are given it. Anything that is not one is no list. */
export function storedDeliveries(value: string | null | undefined): Delivery[] | null {
  if (!value) return null;
  try {
    const list = JSON.parse(value) as unknown;
    if (!Array.isArray(list)) return null;
    return list.filter((item): item is Delivery => !!item && typeof item === "object" && typeof (item as Delivery).label === "string" && Array.isArray((item as Delivery).via))
      .map(({ label, kind, browser, standalone, via, missed }) => ({
        label, kind, ...(browser ? { browser } : {}), ...(standalone ? { standalone: true } : {}), via, ...(missed?.length ? { missed } : {}),
      }));
  } catch {
    return null;
  }
}

export interface DeviceRow {
  id: string;
  label: string;
  device_kind: string | null;
  device_browser: string | null;
  device_standalone: number | null;
  push_endpoint: string | null;
  push_p256dh: string | null;
  push_auth: string | null;
}

/** The person's devices that approve (phones and tablets), oldest first. */
export async function usableDevices(env: Env, userId: string): Promise<DeviceRow[]> {
  const { results } = await env.DB.prepare(
    `SELECT id, label, device_kind, device_browser, device_standalone, push_endpoint, push_p256dh, push_auth FROM mfa_push_devices
     WHERE user_id = ? AND revoked_at IS NULL AND ${USABLE_SQL} ORDER BY created_at ASC LIMIT 10`,
  ).bind(userId).all<DeviceRow>();
  return results;
}

/** The person's verified number when a text can go to it now. */
export async function textablePhone(env: Env, userId: string): Promise<string | null> {
  if (!smsAvailable(env)) return null;
  const row = await env.DB.prepare('SELECT "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?')
    .bind(userId).first<{ phone: string | null; verified: number | boolean | null }>();
  return row?.phone && (row.verified === 1 || row.verified === true) ? row.phone : null;
}

/**
 * How each device would be told now, before any limit: by a notification where they are on, else a phone by text
 * (the number is the person's, so a tablet is texted only through a phone of theirs). `sms`: a text would go out,
 * see `textsNeeded`. A computer is told nothing.
 */
export function usualVia(kind: DeviceKind, push: boolean, sms: boolean): Via[] {
  if (kind === "computer") return [];
  return [push ? "push" : kind === "phone" && sms ? "sms" : "open"];
}

/** A text only stands in for notifications: with them on one phone, none goes out. */
export const textsNeeded = (devices: Array<{ kind: DeviceKind; push: boolean }>): boolean =>
  !devices.some(({ kind, push }) => kind === "phone" && push);

function deliveryOf(device: DeviceRow, via: Via[], missed: Channel[]): Delivery {
  return {
    label: device.label, kind: kindOf(device),
    ...(device.device_browser ? { browser: device.device_browser as DeviceBrowser } : {}),
    ...(device.device_standalone === 1 ? { standalone: true } : {}),
    via: via.length ? via : ["open"], ...(missed.length ? { missed } : {}),
  };
}

function listOf(devices: DeviceRow[], sent: { sms: boolean; push: boolean }, meant: { sms: boolean; push: boolean }, failed: { sms: boolean; push: Set<string> }): Delivery[] {
  return devices.map((device) => {
    const via: Via[] = [];
    const missed: Channel[] = [];
    if (kindOf(device) === "phone" && meant.sms && !(device.push_endpoint && sent.push && !failed.push.has(device.id))) (sent.sms && !failed.sms ? via : missed).push("sms");
    if (device.push_endpoint && meant.push) (sent.push && !failed.push.has(device.id) ? via : missed).push("push");
    return deliveryOf(device, via, missed);
  });
}

/** Drops a subscription the push service no longer knows, unless the browser saved a new one meanwhile. */
export async function dropSubscription(env: Env, deviceId: string, endpoint: string): Promise<void> {
  await env.DB.prepare("UPDATE mfa_push_devices SET push_endpoint = NULL, push_p256dh = NULL, push_auth = NULL, push_saved_at = NULL WHERE id = ? AND push_endpoint = ?")
    .bind(deviceId, endpoint).run();
}

/** One notification to one device, with what the push service answered. A subscription it no longer knows is dropped. */
export async function pushTo(env: Env, device: Pick<DeviceRow, "id" | "push_endpoint" | "push_p256dh" | "push_auth">, notice: ApprovalNotice & { expiresAt: number | null }, ttl: number): Promise<PushResult> {
  if (!device.push_endpoint || !device.push_p256dh || !device.push_auth) return "gone";
  const result = await sendWebPush(env, { endpoint: device.push_endpoint, p256dh: device.push_p256dh, auth: device.push_auth }, {
    payload: { v: 1, kind: notice.kind, title: notice.title, body: notice.body, url: notice.url, tag: notice.kind === "test" ? "workpass-test" : "workpass-request", expiresAt: notice.expiresAt },
    ttl,
    topic: notice.kind === "test" ? "test" : "request",
    urgency: "high",
  });
  if (result === "gone") await dropSubscription(env, device.id, device.push_endpoint).catch(() => undefined);
  return result;
}

/**
 * Tell the person's phones and tablets, except `skip` (the browser asking holds those keys: it cannot answer its
 * own request). Returns what to show about it right away; the sending itself runs after the response. Asking again
 * ("다시 보내기") is the same call, under the same limits.
 */
export async function deliverApprovalRequest(env: Env, input: {
  userId: string;
  notice: ApprovalNotice;
  target: DeliveryTarget;
  skip?: readonly string[];
  /** Tell this device alone: the one the person picked on the sign-in screen. */
  only?: string;
}): Promise<Delivery[]> {
  try {
    const devices = (await usableDevices(env, input.userId)).filter((device) => !input.skip?.includes(device.id) && (!input.only || device.id === input.only));
    if (!devices.length) {
      await input.target.record([]);
      return [];
    }
    const [phone, vapid] = await Promise.all([
      devices.some((device) => kindOf(device) === "phone") ? textablePhone(env, input.userId) : null,
      devices.some((device) => device.push_endpoint) ? vapidKeys(env) : null,
    ]);
    const notified = devices.filter((device) => vapid !== null && device.push_endpoint && kindOf(device) === "phone");
    const push = vapid !== null && await withinBudget(env, "push", input.userId);
    // A text stands in for notifications: where no phone has them, or when they are over their limit.
    const meant = { sms: phone !== null && !(push && notified.length), push: vapid !== null };
    const sent = { sms: meant.sms && await withinBudget(env, "sms", input.userId), push };
    const failed = { sms: false, push: new Set<string>() };
    const first = listOf(devices, sent, meant, failed);
    await input.target.record(first);
    if (!sent.sms && !sent.push) return first;

    await afterResponse(async () => {
      // An answer may already have come, from a device that had WorkPass open: then nothing goes out any more.
      const until = await input.target.openUntil();
      const ttl = until === null ? 0 : Math.floor((until - Date.now()) / 1000);
      if (ttl <= 0) return;
      const jobs: Promise<unknown>[] = [];
      const text = () => sendSms(env, { to: phone!, text: approvalText(env) }).catch((error: unknown) => {
        failed.sms = true;
        // A provider's answer can repeat the number: only the kind of failure is logged.
        console.error("approval text message failed", error instanceof Error ? error.name : "UnknownError");
      });
      if (sent.sms) jobs.push(text());
      if (sent.push) {
        for (const device of devices.filter((item) => item.push_endpoint)) {
          jobs.push(pushTo(env, device, { ...input.notice, expiresAt: until }, ttl).then((result) => {
            if (result !== "sent") failed.push.add(device.id);
          }));
        }
      }
      await Promise.all(jobs);
      // No phone got its notification: the text goes out after all.
      if (phone !== null && sent.push && notified.length && notified.every((device) => failed.push.has(device.id))) {
        meant.sms = true;
        sent.sms = await withinBudget(env, "sms", input.userId);
        if (sent.sms) await text();
      }
      if (failed.sms || failed.push.size) await input.target.record(listOf(devices, sent, meant, failed));
    });
    return first;
  } catch (error) {
    console.error("approval delivery failed", error instanceof Error ? error.name : "UnknownError");
    return [];
  }
}

/**
 * "내 휴대폰으로": "로" or "으로" after a Korean word (after a final consonant other than ㄹ, "으로"). A name that
 * ends in another script ("내 iPhone") cannot be told by its letters, so it takes "에", which fits any.
 */
export function towards(word: string): string {
  const last = word.trim().at(-1) ?? "";
  const code = last.charCodeAt(0) - 0xac00;
  if (code < 0 || code > 11171) return `${word}에`;
  const final = code % 28;
  return `${word}${final === 0 || final === 8 ? "로" : "으로"}`;
}

/**
 * The line under the method on the sign-in screen: where the request will go. Only the account's own sign-in, past
 * its password, is shown it.
 */
export function offerLine(devices: Array<{ label: string; via: Via[] }>): string {
  const [first, ...more] = devices;
  if (!first) return "";
  if (more.length) return `${first.label} 외 ${more.length}대에 요청을 보내요`;
  const sms = first.via.includes("sms");
  const push = first.via.includes("push");
  if (sms && push) return `${first.label}에 문자와 알림을 보내요`;
  if (sms) return `${towards(first.label)} 문자를 보내요`;
  if (push) return `${first.label}에 알림을 보내요`;
  return `${first.label}에서 WorkPass를 열면 요청이 보여요`;
}
