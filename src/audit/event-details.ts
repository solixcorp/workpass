import { deviceLabel, deviceModel } from "../users/device-model";
import type { Env } from "../env";
import { addressSpellings, checkPublicAddress } from "../network/ip-address";
import { matchCorporatePlaces } from "../security/cidr";
import { listPlaces, type Place } from "../security/location-policy";
import { type AuditClient } from "./client";
import { AUDIT_ORIGINS, auditClientGeo, type AuditOrigin } from "./request-context";
import type { AuditEvent } from "./store";

export type AuditRow = Omit<AuditEvent, "client_ip" | "event_context"> & { client_ip: string | null; event_context: string | null };
type KnownDevice = { name: string; kind: "approval" | "trusted" | "browser" };
type PriorUse = { count: number; firstSeenAt: string | null; lastSeenAt: string | null };
type History = {
  id: string;
  loginId: string | null;
  loginAt: string | null;
  loginIp: string | null;
  loginMethod: string | null;
  approvalName: string | null;
  trustedName: string | null;
  browserRegistered: number;
  linkedBrowser: number;
  addressUse: string | null;
  deviceUse: string | null;
  issued: number | null;
};

export function auditRecord(raw: unknown): Record<string, unknown> {
  try {
    const value: unknown = typeof raw === "string" ? JSON.parse(raw) : raw;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch { return {}; }
}

const text = (value: unknown): string | null => typeof value === "string" && value ? value : null;
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value) ? value : null;

/** Digests link rows inside D1. They are omitted from the administrator's raw-context disclosure. */
export function visibleAuditContext(raw: string | null): string | null {
  const context = auditRecord(raw);
  if (!("auditLink" in context)) return raw;
  delete context.auditLink;
  return JSON.stringify(context);
}

export function auditOriginOf(context: Record<string, unknown>): AuditOrigin | null {
  const origin = auditRecord(context.origin);
  const kind = origin.kind as AuditOrigin["kind"];
  if (!AUDIT_ORIGINS.includes(kind)) return null;
  const id = text(origin.id), name = text(origin.name);
  return { kind, ...(id ? { id } : {}), ...(name ? { name } : {}) };
}

const LEGACY_OS = /^(Windows|iOS|Mac OS X|Android|Linux|HarmonyOS)(?: |$)/;

function clientOf(context: Record<string, unknown>): (AuditClient & { label: string | null }) | null {
  const label = text(context.device);
  const current = auditRecord(context.client);
  const userAgent = text(current.userAgent);
  if (userAgent) {
    return {
      label: deviceLabel(userAgent, text(current.model)), model: text(current.model) ?? deviceModel(userAgent), userAgent, browser: text(current.browser), browserVersion: text(current.browserVersion), os: text(current.os), osVersion: text(current.osVersion),
      kind: current.kind === "phone" || current.kind === "tablet" || current.kind === "computer" ? current.kind : null,
      inApp: typeof current.inApp === "boolean" ? current.inApp : null,
    };
  }
  if (!label) return null;
  const os = LEGACY_OS.exec(label)?.[1] ?? null;
  return {
    label, browser: os ? label.slice(os.length).trim() || null : null, os: os === "Mac OS X" ? "macOS" : os,
    kind: os === "Windows" || os === "Mac OS X" ? "computer" : null,
    browserVersion: null, osVersion: null, inApp: null, userAgent: null,
  };
}

/** Correlated probes use the account and a matching digest, never the target or UA. One D1 read per page. */
const HISTORY_SQL = `WITH inputs AS (
  SELECT json_extract(value, '$.id') AS id, json_extract(value, '$.actor') AS actor,
         json_extract(value, '$.at') AS at, json_extract(value, '$.ip') AS ip,
         json_extract(value, '$.sessionHash') AS sessionHash, json_extract(value, '$.browserDigest') AS browserDigest,
         json_extract(value, '$.issued') AS issued, json_extract(value, '$.approvalId') AS approvalId
  FROM json_each(?)
), visits AS (
  SELECT inputs.*, login.id AS loginId, login.occurred_at AS loginAt, login.method AS loginMethod, login.ip AS loginIp,
         CASE WHEN inputs.issued THEN COALESCE(login.browser_digest, inputs.browserDigest) ELSE inputs.browserDigest END AS browser,
         CASE WHEN inputs.browserDigest = login.browser_digest THEN 1 ELSE 0 END AS linkedBrowser,
         CASE WHEN inputs.issued OR inputs.browserDigest = login.browser_digest THEN login.visitor_digest END AS visitor
  FROM inputs LEFT JOIN login_history AS login ON login.id = (
    SELECT id FROM login_history WHERE user_id = inputs.actor AND session_token_hash = inputs.sessionHash
      AND (inputs.issued OR occurred_at <= inputs.at) ORDER BY occurred_at DESC LIMIT 1
  )
)
SELECT v.id, v.loginId, v.loginAt, v.loginMethod, v.loginIp, v.issued, v.linkedBrowser,
  (SELECT p.label FROM mfa_push_devices p WHERE p.user_id = v.actor AND p.created_at <= v.at
    AND (p.revoked_at IS NULL OR p.revoked_at > v.at) AND p.id = COALESCE(v.approvalId, (
      SELECT CASE WHEN json_valid(e.event_context) THEN json_extract(e.event_context, '$.approvalDeviceId') END FROM audit_events e
      WHERE e.actor_user_id = v.actor AND e.event_type = 'mfa.push.device.enroll' AND e.outcome = 'success' AND e.occurred_at <= v.at
        AND v.browser IS NOT NULL AND CASE WHEN json_valid(e.event_context) THEN json_extract(e.event_context, '$.auditLink.browserDigest') END = v.browser
      ORDER BY e.occurred_at DESC LIMIT 1
    )) LIMIT 1) AS approvalName,
  (SELECT t.label FROM trusted_devices t WHERE t.user_id = v.actor AND t.visitor_digest = v.visitor
    AND t.created_at <= v.at AND t.expires_at > v.at AND (t.revoked_at IS NULL OR t.revoked_at > v.at) LIMIT 1) AS trustedName,
  EXISTS (SELECT 1 FROM login_history WHERE user_id = v.actor AND browser_digest = v.browser AND occurred_at < v.at) AS browserRegistered,
  CASE WHEN v.actor IS NOT NULL AND v.ip IS NOT NULL THEN (
    SELECT json_object('count', COUNT(*), 'firstSeenAt', MIN(occurred_at), 'lastSeenAt', MAX(occurred_at)) FROM login_history
    WHERE user_id = v.actor AND ip = v.ip AND occurred_at < v.at AND id IS NOT CASE WHEN v.issued THEN v.loginId END
  ) END AS addressUse,
  CASE WHEN v.actor IS NOT NULL AND v.browser IS NOT NULL THEN (
    SELECT json_object('count', COUNT(*), 'firstSeenAt', MIN(occurred_at), 'lastSeenAt', MAX(occurred_at)) FROM login_history
    WHERE user_id = v.actor AND browser_digest = v.browser AND occurred_at < v.at AND id IS NOT CASE WHEN v.issued THEN v.loginId END
  ) END AS deviceUse
FROM visits v`;

function historyOf(raw: string | null | undefined): PriorUse | null {
  const usage = auditRecord(raw);
  return typeof usage.count === "number" ? { count: usage.count, firstSeenAt: text(usage.firstSeenAt), lastSeenAt: text(usage.lastSeenAt) } : null;
}

export async function enrichAuditPage(env: Env, rows: AuditRow[], detail = false, networkPlaces?: Place[]) {
  const inputs = rows.map((row) => {
    const context = auditRecord(row.event_context);
    const origin = auditOriginOf(context);
    const link = auditRecord(context.auditLink);
    const actor = origin?.kind === "person" || origin?.kind === "admin" ? row.actor_user_id : null;
    return { row, context, origin, actor, at: row.occurred_at, id: row.id, ip: row.client_ip,
      sessionHash: actor ? digest(link.sessionHash) : null, browserDigest: actor ? digest(link.browserDigest) : null,
      issued: actor !== null && link.issued === true,
      approvalId: actor && row.event_type.startsWith("mfa.push.") ? text(context.approvalDeviceId) : null,
    };
  });
  const [places, history] = await Promise.all([
    networkPlaces ?? (rows.some((row) => row.client_ip) ? listPlaces(env, true) : []),
    inputs.some((item) => item.actor) ? env.DB.prepare(HISTORY_SQL)
      .bind(JSON.stringify(inputs.map(({ row: _row, context: _context, origin: _origin, ...input }) => input)))
      .all<History>().then((result) => result.results).catch(() => []) : [],
  ]);
  const byId = new Map(history.map((row) => [row.id, row]));
  return Promise.all(inputs.map(async ({ row, context, origin, actor }) => {
    const geo = auditClientGeo(context);
    const client = clientOf(context);
    const item = byId.get(row.id);
    const address = historyOf(item?.addressUse);
    const device = historyOf(item?.deviceUse);
    const knownDevice: KnownDevice | null = item?.approvalName ? { name: item.approvalName, kind: "approval" }
      : item?.trustedName ? { name: item.trustedName, kind: "trusted" }
      : item?.browserRegistered ? { name: client?.label ?? "브라우저", kind: "browser" } : null;
    const company = row.client_ip ? matchCorporatePlaces(places, { ip: row.client_ip, asns: [geo?.asn] }) : null;
    const network = {
      place: [geo?.city, geo?.region !== geo?.city ? geo?.region : null, geo?.country].filter(Boolean).join(", ") || company?.placeName || null,
      country: geo?.country ?? null, asn: geo?.asn ?? null,
      organisation: text(auditRecord(context.geo).asOrganization),
      // Nothing is said of an address that is on no public network, unless it is a registered place.
      company: company?.matched ? true : row.client_ip && !checkPublicAddress(row.client_ip).ok ? null : false,
    };
    const small = client ? { label: client.label, browser: client.browser, os: client.os, kind: client.kind } : null;
    const base = { origin, network, knownDevice, unusual: { address: address ? address.count === 0 : null, device: device ? device.count === 0 : null } };
    if (!detail) return { ...base, client: small };
    const login = item?.loginId && item.loginAt ? { id: item.loginId, at: item.loginAt, method: item.loginMethod, ip: item.loginIp } : null;
    const checkId = text(auditRecord(context.auditLink).checkId);
    const signalLogin = login && (item?.issued || (item?.linkedBrowser && row.client_ip && row.client_ip === login.ip)) ? login.id : null;
    const [signals, addressSnapshot] = await Promise.all([
      row.actor_user_id && (checkId || signalLogin) ? visitSignals(env, row.actor_user_id, checkId, signalLogin, item?.issued ? login?.at ?? row.occurred_at : row.occurred_at) : null,
      row.client_ip ? snapshotAt(env, row.client_ip, row.occurred_at) : null,
    ]);
    return { ...base, client, history: { address, device }, login, signals, signalBasis: signals ? (checkId ? "request" : "login") : null, addressSnapshot };
  }));
}

async function visitSignals(env: Env, user: string, check: string | null, login: string | null, at: string) {
  const flags = { vpn: "vpn", proxy: "proxy", tampering: "tampering", developerTools: "developer_tools", virtualMachine: "virtual_machine",
    torNode: "tor_node", datacenter: "datacenter", rareDevice: "rare_device", privacySettings: "privacy_settings", attackSource: "attack_source",
    antiDetectBrowser: "anti_detect_browser", highActivity: "high_activity", incognito: "incognito", emailSpam: "email_spam", visitorFound: "visitor_found" };
  const extra = { bot: "bot", suspectScore: "suspect_score", confidence: "confidence", vpnConfidence: "vpn_confidence", vpnOriginCountry: "vpn_origin_country",
    vpnOriginTimezone: "vpn_origin_timezone", proxyConfidence: "proxy_confidence", proxyType: "proxy_type", proxyProvider: "proxy_provider", tamperingConfidence: "tampering_confidence" };
  const columns = Object.entries({ ...flags, ...extra }).map(([label, column]) => `${column} AS ${label}`).join(", ");
  const row = await env.DB.prepare(`SELECT ${columns} FROM device_check_signals WHERE user_id = ?
    AND ${check ? "id" : "login_id"} = ? AND source = 'fingerprint' AND checked_at <= ? ORDER BY checked_at DESC LIMIT 1`)
    .bind(user, check ?? login, at).first<Record<string, string | number | null>>().catch(() => null);
  const found = Object.entries(row ?? {}).filter(([, value]) => value !== null)
    .map(([key, value]) => [key, Object.hasOwn(flags, key) ? value === 1 : value]);
  return found.length ? Object.fromEntries(found) : null;
}

async function snapshotAt(env: Env, ip: string, at: string) {
  const publicIp = checkPublicAddress(ip);
  const spellings = publicIp.ok ? addressSpellings(ip, publicIp.address) : [ip];
  const row = await env.DB.prepare(`SELECT snapshot, known_at AS knownAt FROM login_ip_snapshots
    WHERE ip IN (SELECT value FROM json_each(?)) AND snapshot IS NOT NULL AND known_at <= ?
    ORDER BY known_at DESC LIMIT 1`).bind(JSON.stringify(spellings), at)
    .first<{ snapshot: string; knownAt: string }>().catch(() => null);
  return row ? { knownAt: row.knownAt, data: auditRecord(row.snapshot) } : null;
}
