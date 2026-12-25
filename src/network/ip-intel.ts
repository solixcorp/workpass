/**
 * Information about the addresses people sign in from, for administrators.
 *
 * After a credential was proven and the sign-in recorded, the address is looked
 * up at an outside service (ip.net.coffee, src/network/ip-intel-source.ts) behind
 * the response: the sign-in never waits for it and never changes because of it,
 * and any failure is swallowed with only its kind logged. Anonymous requests are
 * never looked up. The heavier parts are asked for only when an administrator
 * opens the address, the latency probe only when one presses its button.
 *
 * This is information for administrators, NOT an input to blocking, step-up or
 * location rules: an unofficial service must not be able to lock people out or
 * let them in. Nothing here is read by any sign-in decision.
 */

import { afterResponse } from "../audit/request-context";
import type { Env } from "../env";
import { parseAsnNumber } from "../security/cidr";
import { consumeBudgets, type BudgetLimit } from "../security/rate-budget";
import { judgeLists } from "./dnsbl";
import { checkPublicAddress, type CheckedAddress } from "./ip-address";
import { mergePlace } from "./place";
import { askSource, text, type DnsblData, type IntelKind, type LookupData, type PingData } from "./ip-intel-source";
import {
  backoffUntil, claimEntry, clearBackoff, entryOf, isFresh, noteBackoff, readEntries, saveAnswer, saveEdge, saveFailure, saveSnapshot,
  type IntelEntry,
} from "./ip-intel-store";

type Address = Extract<CheckedAddress, { ok: true }>;

/** `network.ip_lookup` (NETWORK_IP_LOOKUP): on unless "off". Off, nothing is sent; what is stored still shows. */
export const ipLookupEnabled = (env: Env) => env.NETWORK_IP_LOOKUP?.trim().toLowerCase() !== "off";

/** All requests to the service together, from every isolate. */
export const SOURCE_BUDGET: readonly BudgetLimit[] = [["ip_intel:minute", 30, 60_000], ["ip_intel:day", 1500, 86_400_000]];

export const SIGN_IN_KINDS: readonly IntelKind[] = ["lookup", "radar", "dnsbl"];
export const PAGE_KINDS: readonly IntelKind[] = ["lookup", "radar", "dnsbl", "heat", "bgp", "asncos"];
const NETWORK_KINDS = new Set<IntelKind>(["radar", "asncos"]);
/** A failed kind is not asked again before this, unless an administrator asks. */
const AFTER_FAILURE_MS = 5 * 60_000;
/** An answer that could not be read will not read better soon. */
const AFTER_BAD_ANSWER_MS = 6 * 60 * 60_000;
const BAD_ANSWERS = new Set(["invalid", "refused", "too_large", "redirect"]);
/** The service is still putting together its list of companies, or some probes had not answered. */
const AFTER_PENDING_MS = 20_000;

/** The service has no blocklist or activity answer for IPv6. */
export const unsupportedFor = (kind: IntelKind, version: 4 | 6) => version === 6 && (kind === "dnsbl" || kind === "heat");

export function subjectOf(kind: IntelKind, address: string, asn: number | null): string | null {
  if (!NETWORK_KINDS.has(kind)) return address;
  return asn ? `AS${asn}` : null;
}

const pendingPing = (entry: IntelEntry | null) => entry?.kind === "ping" && ((entry.data as PingData | null)?.pending.length ?? 0) > 0;

export function shouldAsk(entry: IntelEntry | null, now: number, force = false): boolean {
  if (entry?.pendingUntil && Date.parse(entry.pendingUntil) > now) return false;
  if (force) return true;
  if (isFresh(entry, now) && !(pendingPing(entry) && now - Date.parse(entry!.fetchedAt!) > AFTER_PENDING_MS)) return false;
  if (entry?.failure && entry.checkedAt) {
    const wait = entry.failure === "pending" ? AFTER_PENDING_MS : BAD_ANSWERS.has(entry.failure) ? AFTER_BAD_ANSWER_MS : AFTER_FAILURE_MS;
    if (now - Date.parse(entry.checkedAt) < wait) return false;
  }
  return true;
}

const inflight = new Map<string, Promise<void>>();
/** The shared budget is counted one request at a time within an isolate (its read and write are two steps). */
let budgetTurn: Promise<unknown> = Promise.resolve();
function spendBudget(env: Env) {
  const turn = budgetTurn.then(() => consumeBudgets(env, SOURCE_BUDGET), () => consumeBudgets(env, SOURCE_BUDGET));
  budgetTurn = turn.catch(() => undefined);
  return turn;
}

/** One question to the service, once per isolate and, through a lease, once across isolates. Never throws. */
function askOnce(env: Env, kind: IntelKind, subject: string): Promise<void> {
  const id = `${kind}:${subject}`;
  const running = inflight.get(id);
  if (running) return running;
  const work = (async () => {
    const now = Date.now();
    if (await backoffUntil(env, now) !== null) return;
    if (!await claimEntry(env, kind, subject, now)) return;
    const budget = await spendBudget(env);
    if (!budget?.allowed) {
      await saveFailure(env, kind, subject, "budget", now);
      return;
    }
    const answer = await askSource(kind, subject);
    const after = Date.now();
    if (answer.ok) {
      await saveAnswer(env, kind, subject, answer.data, after);
      await clearBackoff(env);
      return;
    }
    await saveFailure(env, kind, subject, answer.failure, after);
    if (answer.failure === "rate_limited" || answer.failure === "server_error") await noteBackoff(env, answer.failure, answer.retryAfter, after);
  })()
    .catch((error: unknown) => console.error("ip information request failed", { kind, name: error instanceof Error ? error.name : "UnknownError" }))
    .finally(() => inflight.delete(id));
  inflight.set(id, work);
  return work;
}

/** Bring the given kinds up to date: the address itself first, as its network comes from it. */
export async function gather(env: Env, address: Address, kinds: readonly IntelKind[], options: { force?: boolean } = {}): Promise<void> {
  if (!ipLookupEnabled(env)) return;
  const wanted = kinds.filter((kind) => !unsupportedFor(kind, address.version));
  let entries = await readEntries(env, [["lookup", address.address]]);
  if (wanted.includes("lookup") && shouldAsk(entryOf(entries, "lookup", address.address), Date.now(), options.force)) {
    await askOnce(env, "lookup", address.address);
    entries = await readEntries(env, [["lookup", address.address]]);
  }
  const asn = (entryOf(entries, "lookup", address.address)?.data as LookupData | null)?.asn ?? null;
  const rest = wanted.filter((kind) => kind !== "lookup")
    .map((kind): readonly [IntelKind, string | null] => [kind, subjectOf(kind, address.address, asn)])
    .filter((pair): pair is readonly [IntelKind, string] => pair[1] !== null);
  const current = await readEntries(env, rest);
  const now = Date.now();
  await Promise.all(rest.filter(([kind, subject]) => shouldAsk(entryOf(current, kind, subject), now, options.force)).map(([kind, subject]) => askOnce(env, kind, subject)));
}

/** Which of the kinds an opened page would ask for now, and which are being asked for already. */
export async function kindsToAsk(env: Env, address: Address, kinds: readonly IntelKind[], now = Date.now()): Promise<{ ask: IntelKind[]; running: IntelKind[] }> {
  if (!ipLookupEnabled(env)) return { ask: [], running: [] };
  const lookup = entryOf(await readEntries(env, [["lookup", address.address]]), "lookup", address.address);
  const asn = (lookup?.data as LookupData | null)?.asn ?? null;
  const pairs = kinds.filter((kind) => !unsupportedFor(kind, address.version))
    .map((kind): readonly [IntelKind, string | null] => [kind, subjectOf(kind, address.address, asn)]);
  const entries = await readEntries(env, pairs.filter((pair): pair is readonly [IntelKind, string] => pair[1] !== null));
  const ask: IntelKind[] = [];
  const running: IntelKind[] = [];
  for (const [kind, subject] of pairs) {
    // Without the address there is no network yet: that kind waits for the lookup.
    const entry = subject === null ? lookup : entryOf(entries, kind, subject);
    if (entry?.pendingUntil && Date.parse(entry.pendingUntil) > now) running.push(kind);
    else if (shouldAsk(entry, now)) ask.push(kind);
  }
  return { ask, running };
}

// --- What a sign-in keeps ---

export type NetworkType = "public_service" | "datacenter" | "mobile" | "business" | "education" | "government" | "residential" | "isp";

/** The kind of connection, as the service describes it; not a judgement of ours. */
export function networkType(lookup: LookupData): NetworkType | null {
  const { flags, companyType, asnKind } = lookup;
  if (flags.publicService) return "public_service";
  if (flags.datacenter || companyType === "hosting" || asnKind === "hosting" || asnKind === "cdn") return "datacenter";
  if (flags.mobile || asnKind === "mobile") return "mobile";
  if (companyType === "business") return "business";
  if (companyType === "education") return "education";
  if (companyType === "government") return "government";
  if (flags.residential || asnKind === "residential") return "residential";
  if (companyType === "isp") return "isp";
  return null;
}

export interface AddressSnapshot {
  type: NetworkType | null;
  provider: string | null;
  asn: number | null;
  asOrganization: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  flags: { vpn: boolean | null; proxy: boolean | null; tor: boolean | null; datacenter: boolean | null; abuser: boolean | null; mobile: boolean | null };
  trustScore: number | null;
}

/** Small enough to keep with every sign-in: the type, provider, flags, the service's score, place and network. */
export function snapshotOf(lookup: LookupData): AddressSnapshot {
  const place = mergePlace(lookup);
  return {
    type: networkType(lookup),
    provider: lookup.companyName ?? lookup.isp ?? lookup.asOrganization,
    asn: lookup.asn,
    asOrganization: lookup.asOrganization,
    countryCode: place.countryCode,
    region: place.region,
    city: place.city,
    flags: {
      vpn: lookup.flags.vpn, proxy: lookup.flags.proxy, tor: lookup.flags.tor,
      datacenter: lookup.flags.datacenter, abuser: lookup.flags.abuser, mobile: lookup.flags.mobile,
    },
    trustScore: lookup.trustScore,
  };
}

export interface EdgeData {
  colo: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  timezone: string | null;
  asn: number | null;
  asOrganization: string | null;
  tlsVersion: string | null;
  httpProtocol: string | null;
  clientTcpRtt: number | null;
}

/** Our own Cloudflare data of the request (request.cf), not the service's. */
export function edgeOf(cf: unknown): EdgeData {
  const c = typeof cf === "object" && cf !== null ? cf as Record<string, unknown> : {};
  const pick = (value: unknown, pattern: RegExp) => (typeof value === "string" && pattern.test(value) ? value : null);
  const rtt = typeof c.clientTcpRtt === "number" && Number.isInteger(c.clientTcpRtt) && c.clientTcpRtt >= 0 && c.clientTcpRtt <= 60_000 ? c.clientTcpRtt : null;
  return {
    colo: pick(c.colo, /^[A-Z]{3}$/),
    country: pick(c.country, /^[A-Z]{2}$/),
    region: text(c.region, 80),
    city: text(c.city, 80),
    timezone: pick(c.timezone, /^[A-Za-z_]+(?:\/[A-Za-z0-9_+-]+){0,2}$/),
    asn: parseAsnNumber(c.asn),
    asOrganization: text(c.asOrganization, 120),
    tlsVersion: pick(c.tlsVersion, /^TLSv1(?:\.[0-3])?$/),
    httpProtocol: pick(c.httpProtocol, /^HTTP\/[0-9.]{1,3}$/i),
    clientTcpRtt: rtt,
  };
}

interface Located { headers: { get(name: string): string | null }; cf?: unknown }

async function collectForSignIn(env: Env, request: Located, loginId: string, ip: string): Promise<void> {
  try {
    await saveEdge(env, loginId, ip, edgeOf(request.cf), Date.now());
    const address = checkPublicAddress(ip);
    if (!address.ok) return;
    await gather(env, address, SIGN_IN_KINDS);
    const entry = entryOf(await readEntries(env, [["lookup", address.address]]), "lookup", address.address);
    if (entry?.data && entry.fetchedAt) await saveSnapshot(env, loginId, ip, snapshotOf(entry.data as LookupData), entry.fetchedAt, Date.now());
  } catch (error) {
    console.error("sign-in address information failed", { name: error instanceof Error ? error.name : "UnknownError" });
  }
}

/** Called where a proven sign-in is recorded. Returns at once: the work runs after the response. */
export function noteSignIn(env: Env, request: Located, loginId: string, ip: string | null): void {
  if (!ip) return;
  void afterResponse(() => collectForSignIn(env, request, loginId, ip)).catch(() => undefined);
}

// --- What the address page reads ---

export type SectionState = "fresh" | "stale" | "missing" | "unsupported";
export interface Section {
  state: SectionState;
  fetchedAt: string | null;
  checkedAt: string | null;
  /** Why the last attempt did not answer, when it did not. */
  failure: string | null;
  data: unknown;
}

function section(entry: IntelEntry | null, now: number, unsupported: boolean): Section {
  if (unsupported) return { state: "unsupported", fetchedAt: null, checkedAt: null, failure: null, data: null };
  const base = { fetchedAt: entry?.fetchedAt ?? null, checkedAt: entry?.checkedAt ?? null, failure: entry?.failure ?? null };
  if (!entry?.fetchedAt || entry.data == null) return { state: "missing", ...base, data: null };
  let data = entry.data;
  if (entry.kind === "dnsbl") {
    const dnsbl = data as DnsblData;
    data = dnsbl.supported ? { supported: true, checkedAt: dnsbl.checkedAt, ...judgeLists(dnsbl.results) } : dnsbl;
  }
  if (entry.kind === "lookup") data = { ...(data as LookupData), place: mergePlace(data as LookupData) };
  return { state: isFresh(entry, now) ? "fresh" : "stale", ...base, data };
}

export async function addressSections(env: Env, address: Address, now = Date.now()): Promise<{ asn: number | null; sections: Record<IntelKind, Section> }> {
  const lookup = entryOf(await readEntries(env, [["lookup", address.address]]), "lookup", address.address);
  const asn = (lookup?.data as LookupData | null)?.asn ?? null;
  const kinds: IntelKind[] = [...PAGE_KINDS, "ping"];
  const pairs = kinds.map((kind) => [kind, subjectOf(kind, address.address, asn)] as const);
  const entries = await readEntries(env, pairs.filter((pair): pair is readonly [IntelKind, string] => pair[1] !== null));
  const sections = {} as Record<IntelKind, Section>;
  for (const [kind, subject] of pairs) sections[kind] = section(entryOf(entries, kind, subject), now, unsupportedFor(kind, address.version));
  return { asn, sections };
}

