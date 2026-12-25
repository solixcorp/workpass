/**
 * The outside IP information service, ip.net.coffee (free, unofficial, no key),
 * and how each of its answers is read. Only the address or the network (AS)
 * number leaves: the path is built from the parsed value, the host is fixed,
 * there is no cookie, referrer or account, and the User-Agent is a generic one.
 * Redirects are not followed, an answer must come within a few seconds and be
 * small, and every field is read on its own with a length limit: all of it is
 * untrusted text. Fields about other people (dc_neighbors, related_domains) are
 * never read.
 *
 * What comes back is information for administrators only. It is NOT an input to
 * blocking, step-up or location rules: an unofficial service must not be able to
 * lock people out or let them in.
 */

import { normalizeCidr, parseIp } from "../security/cidr";
import { checkPublicAddress } from "./ip-address";

export const SOURCE_ORIGIN = "https://ip.net.coffee";
export const SOURCE_TIMEOUT_MS = 4_500;
export const SOURCE_MAX_BYTES = 256 * 1024;
const USER_AGENT = "Mozilla/5.0";

export type IntelKind = "lookup" | "radar" | "dnsbl" | "heat" | "bgp" | "asncos" | "ping";
/** Kinds about one address; the others are about its network. */
export const ADDRESS_KINDS: readonly IntelKind[] = ["lookup", "dnsbl", "heat", "bgp", "ping"];

/** The probe places asked for, by the service's own node ids (its public /ping/ page names them). */
export const PING_NODES = ["n01", "n02", "n03", "n04", "n09", "n11", "n13", "n15"] as const;
export type PingNode = typeof PING_NODES[number];

export type SourceFailure = "timeout" | "network" | "rate_limited" | "server_error" | "refused" | "redirect" | "too_large" | "invalid" | "pending";
export type SourceAnswer<T> = { ok: true; data: T } | { ok: false; failure: SourceFailure; retryAfter?: number };

/** `AS4766` for a network, the canonical address for the rest. */
export function sourcePath(kind: IntelKind, subject: string): string | null {
  if (kind === "radar" || kind === "asncos") {
    const match = /^AS([1-9]\d{0,9})$/.exec(subject);
    const asn = match ? Number(match[1]) : NaN;
    if (!Number.isSafeInteger(asn) || asn > 4_294_967_295) return null;
    return `/api/ipv2/${kind}/${asn}`;
  }
  const checked = checkPublicAddress(subject);
  if (!checked.ok || checked.address !== subject) return null;
  if (kind === "lookup") return `/api/ip/lookup/${checked.address}`;
  if (kind === "ping") return `/api/ping/global?host=${encodeURIComponent(checked.address)}&${PING_NODES.map((node) => `node=${node}`).join("&")}`;
  return `/api/ipv2/${kind}/${checked.address}`;
}

async function readCapped(response: Response): Promise<string | null> {
  const declared = Number(response.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > SOURCE_MAX_BYTES) return null;
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > SOURCE_MAX_BYTES) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder("utf-8", { fatal: false }).decode(all);
}

function retryAfterSeconds(response: Response): number | undefined {
  const seconds = Number(response.headers.get("retry-after") ?? "");
  return Number.isFinite(seconds) && seconds > 0 ? Math.min(Math.ceil(seconds), 3600) : undefined;
}

/** One request to the service. Never throws; says only what kind of failure it was. */
export async function askSource(kind: IntelKind, subject: string): Promise<SourceAnswer<unknown>> {
  const path = sourcePath(kind, subject);
  if (!path) return { ok: false, failure: "invalid" };
  let response: Response;
  try {
    response = await fetch(`${SOURCE_ORIGIN}${path}`, {
      method: "GET",
      redirect: "manual",
      headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      signal: AbortSignal.timeout(SOURCE_TIMEOUT_MS),
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    return { ok: false, failure: name === "TimeoutError" || name === "AbortError" ? "timeout" : "network" };
  }
  try {
    if (response.status >= 300 && response.status < 400) return { ok: false, failure: "redirect" };
    if (response.status === 429) return { ok: false, failure: "rate_limited", retryAfter: retryAfterSeconds(response) };
    if (response.status >= 500) return { ok: false, failure: "server_error", retryAfter: retryAfterSeconds(response) };
    if (response.status !== 200) return { ok: false, failure: "refused" };
    const text = await readCapped(response);
    if (text === null) return { ok: false, failure: "too_large" };
    let raw: unknown;
    try { raw = JSON.parse(text); } catch { return { ok: false, failure: "invalid" }; }
    const data = parseAnswer(kind, subject, raw);
    if (data === "pending") return { ok: false, failure: "pending" };
    return data === null ? { ok: false, failure: "invalid" } : { ok: true, data };
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    return { ok: false, failure: name === "TimeoutError" || name === "AbortError" ? "timeout" : "network" };
  } finally {
    // A body left unread holds the connection.
    if (!response.bodyUsed) await response.body?.cancel().catch(() => undefined);
  }
}

// --- Reading the answers, field by field ---

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

/** One line of plain text: control, bidirectional and zero-width characters removed, at most `max` characters. */
export function text(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, "").replace(/\s+/g, " ").trim();
  if (!clean) return null;
  const chars = [...clean];
  return chars.length > max ? chars.slice(0, max).join("").trimEnd() : clean;
}

/** A word of an enumeration (`isp`, `hosting`, `notfound`): lower case letters, digits and `_` only. */
function word(value: unknown, max = 24): string | null {
  if (typeof value !== "string") return null;
  const lower = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  return /^[a-z][a-z0-9_]*$/.test(lower) && lower.length <= max ? lower : null;
}

const bool = (value: unknown): boolean | null => (typeof value === "boolean" ? value : null);

function int(value: unknown, min: number, max: number): number | null {
  const number = typeof value === "string" && /^-?\d{1,12}$/.test(value.trim()) ? Number(value) : value;
  return typeof number === "number" && Number.isSafeInteger(number) && number >= min && number <= max ? number : null;
}

function num(value: unknown, min: number, max: number, digits = 2): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) return null;
  const scale = 10 ** digits;
  return Math.round(value * scale) / scale;
}

const asn = (value: unknown): number | null => int(value, 1, 4_294_967_295);
const countryCode = (value: unknown): string | null => (typeof value === "string" && /^[A-Za-z]{2}$/.test(value.trim()) ? value.trim().toUpperCase() : null);
const day = (value: unknown): string | null => (typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value)) ? value : null);

/** Seconds since 1970 as an ISO time, for times between 2000 and 2100. */
function epoch(value: unknown): string | null {
  const seconds = int(value, 946_684_800, 4_102_444_800);
  return seconds === null ? null : new Date(seconds * 1000).toISOString();
}

function hostname(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const host = value.trim().toLowerCase().replace(/\.$/, "");
  return host.length > 0 && host.length <= 253 && /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host) ? host : null;
}

function list<T>(value: unknown, max: number, read: (item: unknown) => T | null): T[] {
  if (!Array.isArray(value)) return [];
  const out: T[] = [];
  for (const item of value.slice(0, max * 2)) {
    const read1 = read(item);
    if (read1 !== null) out.push(read1);
    if (out.length >= max) break;
  }
  return out;
}

const same = (a: string, b: string) => {
  const x = parseIp(a);
  const y = parseIp(b);
  return x !== null && y !== null && x.version === y.version && x.value === y.value;
};

export interface GeoSource { src: string; countryCode: string | null; country: string | null; region: string | null; city: string | null; lat: number | null; lon: number | null; accuracyKm: number | null }
export interface LookupData {
  ip: string;
  cidr: string | null;
  range: { first: string; last: string; prefix: number } | null;
  flags: { datacenter: boolean | null; residential: boolean | null; mobile: boolean | null; vpn: boolean | null; proxy: boolean | null; tor: boolean | null; crawler: boolean | null; abuser: boolean | null; bogon: boolean | null; publicService: boolean | null };
  companyType: string | null;
  companyName: string | null;
  isp: string | null;
  datacenterName: string | null;
  asn: number | null;
  asOrganization: string | null;
  asName: string | null;
  asnKind: string | null;
  asnAllocated: string | null;
  asnIpv4Count: number | null;
  countryCode: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  registeredCountryCode: string | null;
  rdns: string | null;
  rpki: "valid" | "invalid" | "notfound" | null;
  trustScore: number | null;
  abuser: { score: number | null; level: string | null; threats: string[] };
  aiVerdict: { label: string; confidence: number | null } | null;
  publicService: { service: string | null; operator: string | null; type: string | null } | null;
  geo: GeoSource[];
  history: {
    locations: Array<{ src: string | null; countryCode: string | null; region: string | null; city: string | null; seenAt: string }>;
    asns: Array<{ asn: number | null; organization: string | null; seenAt: string }>;
    companies: Array<{ name: string; type: string | null; seenAt: string }>;
  };
}

function geoSource(item: unknown): GeoSource | null {
  if (!isObject(item)) return null;
  const src = typeof item.src === "string" && /^[a-z0-9]{1,6}$/i.test(item.src) ? item.src.toLowerCase() : null;
  if (!src) return null;
  return {
    src,
    countryCode: countryCode(item.country_code),
    country: text(item.country, 60),
    region: text(item.region, 80),
    city: text(item.city, 80),
    lat: num(item.lat, -90, 90, 4),
    lon: num(item.lon, -180, 180, 4),
    accuracyKm: int(item.accuracy_km, 0, 20_000),
  };
}

/** `0 (Very Low)`, `0.0012 (Low)`: the number and the word in the brackets. */
function abuserScore(value: unknown): { score: number | null; level: string | null } {
  if (typeof value !== "string") return { score: null, level: null };
  const match = /^\s*(\d{1,3}(?:\.\d{1,8})?)\s*(?:\(([A-Za-z ]{1,20})\))?\s*$/.exec(value);
  if (!match) return { score: null, level: null };
  const score = Number(match[1]);
  return { score: Number.isFinite(score) && score <= 100 ? score : null, level: word(match[2] ?? null) };
}

export function parseLookup(raw: unknown, address: string): LookupData | null {
  if (!isObject(raw) || typeof raw.ip !== "string" || !same(raw.ip, address)) return null;
  const range = isObject(raw.range) && typeof raw.range.first === "string" && typeof raw.range.last === "string"
    && parseIp(raw.range.first) && parseIp(raw.range.last) && int(raw.range.prefix, 0, 128) !== null
    ? { first: raw.range.first.trim().toLowerCase(), last: raw.range.last.trim().toLowerCase(), prefix: raw.range.prefix as number }
    : null;
  const intelligence = isObject(raw.intelligence) ? raw.intelligence : {};
  const fromScore = abuserScore(raw.abuser_score);
  const verdict = isObject(raw.ai_verdict) ? text(raw.ai_verdict.label, 60) : null;
  const rpki = word(raw.rpki_status);
  const service = isObject(raw.public_service) ? raw.public_service : null;
  return {
    ip: address,
    cidr: normalizeCidr(raw.cidr),
    range,
    flags: {
      datacenter: bool(raw.is_datacenter), residential: bool(raw.isResidential), mobile: bool(raw.is_mobile),
      vpn: bool(raw.is_vpn), proxy: bool(raw.is_proxy), tor: bool(raw.is_tor), crawler: bool(raw.is_crawler),
      abuser: bool(raw.is_abuser), bogon: bool(raw.is_bogon), publicService: bool(raw.is_public_service),
    },
    companyType: word(raw.company_type),
    companyName: text(raw.company_name, 80),
    isp: text(raw.isp, 80),
    datacenterName: text(raw.datacenter_name, 80),
    asn: asn(raw.asn),
    asOrganization: text(raw.asOrganization, 120),
    asName: text(raw.asname, 60),
    asnKind: word(raw.asn_kind),
    asnAllocated: day(raw.asn_allocated),
    asnIpv4Count: int(raw.asn_ipv4_count, 0, 4_294_967_296),
    countryCode: countryCode(raw.countryCode),
    country: text(raw.country, 60),
    region: text(raw.region, 80),
    city: text(raw.city, 80),
    registeredCountryCode: countryCode(raw.registered_country_code),
    rdns: hostname(raw.rdns),
    rpki: rpki === "valid" || rpki === "invalid" || rpki === "notfound" ? rpki : null,
    trustScore: int(raw.trust_score, 0, 100),
    abuser: {
      score: fromScore.score,
      level: word(intelligence.abuser_level) ?? fromScore.level,
      threats: list(intelligence.threats, 10, (item) => word(item, 40)),
    },
    aiVerdict: verdict ? { label: verdict, confidence: isObject(raw.ai_verdict) ? int(raw.ai_verdict.confidence, 0, 100) : null } : null,
    publicService: service ? { service: text(service.service, 60), operator: text(service.operator, 60), type: word(service.service_type) } : null,
    geo: list(raw.geo_sources, 8, geoSource),
    history: {
      locations: list(raw.location_history, 20, (item) => {
        if (!isObject(item)) return null;
        const seenAt = epoch(item.seen_at);
        return seenAt ? { src: typeof item.src === "string" && /^[a-z0-9]{1,6}$/i.test(item.src) ? item.src.toLowerCase() : null, countryCode: countryCode(item.country_code), region: text(item.region, 80), city: text(item.city, 80), seenAt } : null;
      }),
      asns: list(raw.asn_history, 20, (item) => {
        if (!isObject(item)) return null;
        const seenAt = epoch(item.seen_at);
        return seenAt ? { asn: asn(item.asn), organization: text(item.asn_org, 120), seenAt } : null;
      }),
      companies: list(raw.company_history, 20, (item) => {
        if (!isObject(item)) return null;
        const seenAt = epoch(item.seen_at);
        const name = text(item.company_name, 80);
        return seenAt && name ? { name, type: word(item.company_type), seenAt } : null;
      }),
    },
  };
}

/** `available: false`: the service has no figures for this network (it answers `ok: false`), which is an answer too. */
export type RadarData = { asn: number; available: true; human: number; bot: number; days: number } | { asn: number; available: false };
export function parseRadar(raw: unknown, subject: string): RadarData | null {
  if (!isObject(raw) || `AS${asn(raw.asn)}` !== subject) return null;
  if (raw.ok === false && raw.human == null && raw.bot == null) return { asn: Number(subject.slice(2)), available: false };
  if (raw.ok !== true) return null;
  const human = num(raw.human, 0, 100);
  const bot = num(raw.bot, 0, 100);
  const days = typeof raw.range === "string" && /^(\d{1,3})d$/.test(raw.range) ? Number(raw.range.slice(0, -1)) : null;
  if (human === null || bot === null || days === null || human + bot > 100.5) return null;
  return { asn: Number(subject.slice(2)), available: true, human, bot, days };
}

export type HeatData =
  | { supported: false }
  | { supported: true; index: number | null; mode: string | null; change: number | null; days: Array<{ day: string; value: number }>; peak: { day: string; value: number } | null; updatedAt: string | null };
export function parseHeat(raw: unknown): HeatData | null {
  if (!isObject(raw)) return null;
  if (raw.supported === false) return { supported: false };
  if (raw.supported !== true || !Array.isArray(raw.vals) || !Array.isArray(raw.days) || raw.vals.length !== raw.days.length || raw.vals.length > 31) return null;
  const days: Array<{ day: string; value: number }> = [];
  for (let index = 0; index < raw.vals.length; index += 1) {
    const value = int(raw.vals[index], 0, 100);
    const date = day(raw.days[index]);
    if (value === null || date === null) return null;
    days.push({ day: date, value });
  }
  const peak = isObject(raw.peak) && day(raw.peak.day) && int(raw.peak.v, 0, 100) !== null ? { day: raw.peak.day as string, value: raw.peak.v as number } : null;
  return { supported: true, index: int(raw.idx, 0, 100), mode: text(raw.mode, 8), change: int(raw.chg, -10_000, 10_000), days, peak, updatedAt: epoch(raw.updated) };
}

export interface BgpPeer { asn: number; name: string | null; share: number | null; tier1: boolean | null; via: number | null }
export interface BgpData { prefix: string | null; paths: number | null; origins: BgpPeer[]; upstreams: BgpPeer[]; second: BgpPeer[]; observedAt: string | null }
function peer(item: unknown): BgpPeer | null {
  if (!isObject(item)) return null;
  const number = asn(item.asn);
  return number === null ? null : { asn: number, name: text(item.name, 80), share: num(item.share, 0, 100, 1), tier1: bool(item.tier1), via: asn(item.via) };
}
export function parseBgp(raw: unknown): BgpData | null {
  if (!isObject(raw) || raw.error || raw.ok === false) return null;
  const data = { prefix: normalizeCidr(raw.prefix), paths: int(raw.paths, 0, 1_000_000), origins: list(raw.origins, 5, peer), upstreams: list(raw.upstreams, 10, peer), second: list(raw.second, 15, peer), observedAt: epoch(raw.fetched_at) };
  return data.prefix || data.origins.length || data.upstreams.length ? data : null;
}

export interface DnsblEntry { engine: string; zone: string; category: string | null; listed: boolean | null; codes: string[]; status: string | null; ms: number | null }
export type DnsblData = { supported: false } | { supported: true; results: DnsblEntry[]; checkedAt: string | null };
export function parseDnsbl(raw: unknown, address: string): DnsblData | null {
  if (!isObject(raw)) return null;
  if (raw.supported === false) return { supported: false };
  if (raw.ok === false || raw.error || (typeof raw.ip === "string" && !same(raw.ip, address))) return null;
  const results = list(raw.results, 16, (item): DnsblEntry | null => {
    if (!isObject(item)) return null;
    const zone = hostname(item.zone);
    const engine = text(item.engine, 40);
    if (!zone || !engine) return null;
    const codes = list(item.codes, 8, (code) => (typeof code === "string" && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(code) && parseIp(code)?.version === 4 ? code : null));
    return { engine, zone, category: text(item.category, 20), listed: bool(item.listed), codes, status: word(item.status, 16), ms: int(item.ms, 0, 120_000) };
  });
  return results.length ? { supported: true, results, checkedAt: epoch(raw.ts) ?? epoch(raw.fetched_at) } : null;
}

export interface AsnCompaniesData { asn: number; companies: Array<{ name: string; type: string | null; count: number | null }>; total: number | null }
export function parseAsnCompanies(raw: unknown, subject: string): AsnCompaniesData | "pending" | null {
  if (!isObject(raw)) return null;
  if (raw.pending === true) return "pending";
  if (`AS${asn(raw.asn)}` !== subject) return null;
  return {
    asn: Number(subject.slice(2)),
    companies: list(raw.companies, 30, (item) => {
      if (!isObject(item)) return null;
      const name = text(item.name, 80);
      return name ? { name, type: word(item.type), count: int(item.n, 0, 100_000_000) } : null;
    }),
    total: int(raw.total_profiles, 0, 1_000_000_000),
  };
}

export interface PingData { results: Record<PingNode, number | null>; pending: PingNode[] }
export function parsePing(raw: unknown): PingData | null {
  if (!isObject(raw) || !isObject(raw.results)) return null;
  const results = {} as Record<PingNode, number | null>;
  for (const node of PING_NODES) {
    const value = raw.results[node];
    results[node] = typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 10_000 ? Math.round(value) : null;
  }
  const pending = list(raw.pending, PING_NODES.length, (item) => (PING_NODES as readonly string[]).includes(item as string) ? item as PingNode : null);
  return { results, pending };
}

function parseAnswer(kind: IntelKind, subject: string, raw: unknown): unknown {
  switch (kind) {
    case "lookup": return parseLookup(raw, subject);
    case "radar": return parseRadar(raw, subject);
    case "heat": return parseHeat(raw);
    case "bgp": return parseBgp(raw);
    case "dnsbl": return parseDnsbl(raw, subject);
    case "asncos": return parseAsnCompanies(raw, subject);
    case "ping": return parsePing(raw);
  }
}
