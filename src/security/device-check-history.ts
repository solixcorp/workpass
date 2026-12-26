/**
 * Our own history of device checks (docs/security/device-risk-and-trust.md,
 * "Our own record and usage"). Fingerprint keeps a Free plan's events for seven
 * days; this keeps the normalised signals of every verified identification that
 * belonged to a proven credential for as long as the sign-in history (180 days).
 *
 * Nothing raw is stored: no provider JSON, the visitor only as the existing keyed
 * digest, no IP address (the sign-in history has it). A signal that was not
 * provided is NULL, never 0.
 *
 * The same rows let the step right after a sign-in (trusting the browser,
 * opening an app, the location check) use that sign-in's verified result for
 * a short time instead of a second identification: only for the same session,
 * account, address and browser, never for another (keptSessionCheck).
 */

import type { Env } from "../env";
import { edgeClientIp } from "./cidr";
import { digestVisitorId, type FingerprintEvent, type FingerprintRisk } from "./fingerprint";
import { hashSessionToken } from "../users/login-history";
import { noteAuditDeviceCheck } from "../audit/request-context";

/** The sign-in history's own window (src/security/fingerprint-retention.ts). */
const loginHistoryCutoff = (now: Date) => new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000).toISOString();

/** How long a sign-in's verified result may serve the steps that follow it, in the same session. */
export const KEPT_FOR_MS = 10 * 60 * 1000;

export type DeviceCheckAction = "login.password" | "login.passkey" | "login.code" | "app.opening";

const bit = (value: boolean | undefined | null) => (value === undefined || value === null ? null : value ? 1 : 0);
const at = (value: number | undefined) => (value === undefined ? null : new Date(value).toISOString());

/** Binds a kept result to the address and browser it was taken from: a digest, so no address is stored. */
async function requestDigest(env: Env, request: Request): Promise<string> {
  return digestVisitorId(env, `binding:${edgeClientIp(request.headers) ?? "local"}\n${request.headers.get("user-agent") ?? ""}`);
}

export interface DeviceCheckInput {
  userId: string;
  action: DeviceCheckAction;
  request: Request;
  risk: Pick<FingerprintRisk, "action" | "reasons" | "visitorDigest" | "networkDigest" | "countryCode">;
  /** A Fingerprint event, or for the fallback the open-source id's digest and Cloudflare's view of the request. */
  event?: FingerprintEvent | null;
  openDigest?: string | null;
  sessionToken?: string | null;
}

/** Records one check and returns its id. Best effort: a sign-in never fails on its history. */
export async function recordDeviceCheck(env: Env, input: DeviceCheckInput): Promise<string | null> {
  try {
    const id = crypto.randomUUID();
    const event = input.event ?? null;
    const cf = (input.request as Request & { cf?: Record<string, unknown> }).cf ?? {};
    const edgeText = (value: unknown) => (typeof value === "string" && value ? value.slice(0, 80) : null);
    const edgeNumber = (value: unknown) => {
      const number = typeof value === "string" ? Number(value) : typeof value === "number" ? value : Number.NaN;
      return Number.isFinite(number) ? number : null;
    };
    const columns: Record<string, unknown> = {
      id,
      user_id: input.userId,
      session_token_hash: input.sessionToken ? await hashSessionToken(input.sessionToken) : null,
      source: event ? "fingerprint" : "open_source",
      action: input.action,
      checked_at: new Date().toISOString(),
      verdict: input.risk.action,
      reasons: JSON.stringify(input.risk.reasons.slice(0, 20)),
      visitor_digest: event ? input.risk.visitorDigest : null,
      open_digest: event ? null : input.openDigest ?? null,
      network_digest: input.risk.networkDigest,
      request_digest: await requestDigest(env, input.request),
      country_code: input.risk.countryCode ?? null,
    };
    if (event) {
      Object.assign(columns, {
        confidence: event.confidence,
        visitor_found: bit(event.visitorFound),
        first_seen_at: at(event.firstSeenAt),
        last_seen_at: at(event.lastSeenAt),
        vpn: bit(event.vpn),
        vpn_confidence: event.vpnConfidence ?? null,
        vpn_origin_timezone: event.vpnOriginTimezone ?? null,
        vpn_origin_country: event.vpnOriginCountry ?? null,
        vpn_origin_country_confidence: event.vpnOriginCountryConfidence ?? null,
        vpn_methods: event.vpnMethods ? JSON.stringify(event.vpnMethods) : null,
        proxy: bit(event.proxy),
        proxy_confidence: event.proxyConfidence ?? null,
        proxy_type: event.proxyType ?? null,
        proxy_provider: event.proxyProvider ?? null,
        tampering: bit(event.tampering),
        tampering_confidence: event.tamperingConfidence ?? null,
        tampering_anomaly: event.tamperingAnomalyScore ?? null,
        anti_detect_browser: bit(event.antiDetectBrowser),
        developer_tools: bit(event.developerTools),
        suspect_score: event.suspectScore ?? null,
        high_activity: bit(event.highActivityDevice),
        tor_node: bit(event.torNode),
        attack_source: bit(event.attackSource),
        email_spam: bit(event.emailSpam),
        datacenter: bit(event.datacenterIp),
        asn: event.asnV4 ?? event.asnV6 ?? null,
        asn_name: event.asnName ?? null,
        bot: event.bot ?? null,
        incognito: bit(event.incognito),
        virtual_machine: bit(event.virtualMachine),
        rare_device: bit(event.rareDevice),
        privacy_settings: bit(event.privacySettings),
        velocity: event.velocity ? JSON.stringify(event.velocity) : null,
        country_name: event.place?.countryName ?? null,
        region_name: event.place?.region ?? null,
        city_name: event.place?.city ?? null,
        timezone: event.place?.timezone ?? null,
        latitude: event.latitude,
        longitude: event.longitude,
        accuracy_km: event.place?.accuracyKm ?? null,
        browser_name: event.browser?.name ?? null,
        browser_version: event.browser?.version ?? null,
        os_name: event.browser?.os ?? null,
        os_version: event.browser?.osVersion ?? null,
        device_name: event.browser?.device ?? null,
      });
    } else {
      // The fallback has only what Cloudflare saw of the request.
      Object.assign(columns, {
        region_name: edgeText(cf.region),
        city_name: edgeText(cf.city),
        timezone: edgeText(cf.timezone),
        latitude: edgeNumber(cf.latitude),
        longitude: edgeNumber(cf.longitude),
        asn: typeof cf.asn === "number" ? `AS${cf.asn}` : null,
        asn_name: edgeText(cf.asOrganization),
      });
    }
    const names = Object.keys(columns);
    await env.DB.prepare(`INSERT INTO device_check_signals (${names.join(", ")}) VALUES (${names.map(() => "?").join(", ")})`)
      .bind(...names.map((name) => columns[name] ?? null)).run();
    if (event) noteAuditDeviceCheck(input.userId, id);
    return id;
  } catch {
    return null;
  }
}

/**
 * The sign-in a check belonged to, once its session exists. A check whose
 * session owes no second factor is complete now; one that owes it completes
 * when the factor is through (markSessionCheckCompleted).
 */
export async function linkDeviceCheck(env: Env, checkId: string | null | undefined, loginId: string | null, sessionToken: string, owesFactor: boolean): Promise<void> {
  if (!checkId) return;
  try {
    await env.DB.prepare(
      `UPDATE device_check_signals SET login_id = COALESCE(?, login_id), session_token_hash = ?, completed = MAX(completed, ?)
       WHERE id = ?`,
    ).bind(loginId, await hashSessionToken(sessionToken), owesFactor ? 0 : 1, checkId).run();
  } catch {
    // History only.
  }
}

/** The second factor of this session is through: its sign-in is complete. */
export async function markSessionCheckCompleted(env: Env, sessionToken: string): Promise<void> {
  try {
    await env.DB.prepare("UPDATE device_check_signals SET completed = 1 WHERE session_token_hash = ? AND completed = 0")
      .bind(await hashSessionToken(sessionToken)).run();
  } catch {
    // History only.
  }
}

/** Verified MFA replaced this session's token. The original sign-in check keeps its request binding and age. */
export async function transferSessionDeviceCheck(env: Env, userId: string, previous: string, current: string): Promise<void> {
  const [from, to] = await Promise.all([hashSessionToken(previous), hashSessionToken(current)]);
  await env.DB.prepare(`UPDATE device_check_signals SET session_token_hash = ?, completed = 1
    WHERE user_id = ? AND session_token_hash = ? AND action LIKE 'login.%' AND checked_at > ?`)
    .bind(to, userId, from, new Date(Date.now() - KEPT_FOR_MS).toISOString()).run();
}

/** Whether this account already completed a sign-in from the browser behind this open-source id. */
export async function knownOpenBrowser(env: Env, userId: string, openDigest: string): Promise<boolean> {
  const row = await env.DB.prepare(
    `SELECT 1 AS found FROM device_check_signals
     WHERE user_id = ? AND open_digest = ? AND completed = 1 AND checked_at >= ? LIMIT 1`,
  ).bind(userId, openDigest, loginHistoryCutoff(new Date())).first();
  return row !== null;
}

export interface KeptCheck {
  id: string;
  visitorDigest: string;
  verdict: "allow" | "step_up" | "deny";
  reasons: string[];
}

/**
 * The verified Fingerprint result of this very session's sign-in, while it is
 * fresh and the request still comes from the address and browser it was taken
 * from. Never another session's, account's or browser's; never an open-source
 * one. `graceMs` lets a step that was told "no identification needed" finish.
 */
export async function keptSessionCheck(env: Env, input: { sessionToken: string; userId: string; request: Request; graceMs?: number }): Promise<KeptCheck | null> {
  try {
    const since = new Date(Date.now() - KEPT_FOR_MS - (input.graceMs ?? 0)).toISOString();
    const row = await env.DB.prepare(
      `SELECT id, visitor_digest AS visitorDigest, verdict, reasons FROM device_check_signals
       WHERE session_token_hash = ? AND user_id = ? AND source = 'fingerprint' AND action LIKE 'login.%'
         AND visitor_digest IS NOT NULL AND request_digest = ? AND checked_at > ?
       ORDER BY checked_at DESC LIMIT 1`,
    ).bind(await hashSessionToken(input.sessionToken), input.userId, await requestDigest(env, input.request), since)
      .first<{ id: string; visitorDigest: string; verdict: string | null; reasons: string }>();
    if (!row || (row.verdict !== "allow" && row.verdict !== "step_up" && row.verdict !== "deny")) return null;
    const reasons = JSON.parse(row.reasons) as unknown;
    if (!Array.isArray(reasons) || reasons.some((reason) => typeof reason !== "string")) return null;
    return { id: row.id, visitorDigest: row.visitorDigest, verdict: row.verdict, reasons: reasons as string[] };
  } catch {
    return null;
  }
}

/** The retention of the record: the sign-in history's 180 days. */
export function historyCleanup(env: Env, now: Date): D1PreparedStatement {
  return env.DB.prepare("DELETE FROM device_check_signals WHERE checked_at < ?").bind(loginHistoryCutoff(now));
}
