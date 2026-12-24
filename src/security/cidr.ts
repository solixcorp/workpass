import type { Env } from "../env";

/**
 * Pure IPv4/IPv6 CIDR & ASN matching and corporate network resolution.
 * Uses exact BigInt bitmasks — no regex prefix approximations.
 */

export type NetworkTier = "tier0_corporate" | "tier1_clean" | "tier2_degraded" | "tier3_hostile";

export function parseIpv4(raw: string): bigint | null {
  const trimmed = raw.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4) return null;
  let result = 0n;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = (result << 8n) | BigInt(octet);
  }
  return result;
}

export function parseIpv6(raw: string): bigint | null {
  let value = raw.trim().toLowerCase();
  const zoneIdx = value.indexOf("%");
  if (zoneIdx >= 0) value = value.slice(0, zoneIdx);
  if (!value || value.length > 45) return null;

  // Handle IPv4-embedded tail (e.g. ::ffff:192.0.2.1)
  const lastColon = value.lastIndexOf(":");
  if (lastColon >= 0 && value.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4(value.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    value = `${value.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = value.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const groups = side.split(":");
    const nums: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      nums.push(Number.parseInt(group, 16));
    }
    return nums;
  };

  let hextets: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0]!);
    const right = parseSide(doubleColonParts[1]!);
    if (!left || !right || left.length + right.length >= 8) return null;
    const missing = 8 - (left.length + right.length);
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const full = parseSide(value);
    if (!full || full.length !== 8) return null;
    hextets = full;
  }

  let out = 0n;
  for (const h of hextets) {
    out = (out << 16n) | BigInt(h);
  }
  return out;
}

export interface ParsedIp {
  version: 4 | 6;
  value: bigint;
}

export function parseIp(raw: string | null | undefined): ParsedIp | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const v4 = parseIpv4(trimmed);
  if (v4 !== null) return { version: 4, value: v4 };
  const v6 = parseIpv6(trimmed);
  if (v6 !== null) {
    // Normalize IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4 so IPv4 CIDRs match seamlessly.
    if ((v6 >> 32n) === 0xffffn) {
      return { version: 4, value: v6 & 0xffffffffn };
    }
    return { version: 6, value: v6 };
  }
  return null;
}

/** Trust only the address set at Cloudflare ingress. With Pseudo IPv4 in
 * Overwrite Headers mode, the Class E address stands in for the actual IPv6. */
export function edgeClientIp(headers: Pick<Headers, "get"> | undefined): string | null {
  const raw = headers?.get("cf-connecting-ip")?.trim();
  if (!raw || /[%\s]/.test(raw)) return null;
  const ip = parseIp(raw);
  if (!ip) return null;
  if (ip.version === 4 && ip.value >= 0xf0000000n) {
    const original = headers?.get("cf-connecting-ipv6")?.trim();
    return original && !/[%\s]/.test(original) && parseIp(original)?.version === 6 ? original : null;
  }
  return raw;
}

export function isLoopbackIp(address: string | null): boolean {
  const ip = parseIp(address);
  return ip !== null && (ip.version === 4 ? ip.value >> 24n === 127n : ip.value === 1n);
}

function maskBits(bits: number, prefix: number): bigint {
  if (prefix <= 0) return 0n;
  if (prefix >= bits) return (1n << BigInt(bits)) - 1n;
  return ((1n << BigInt(prefix)) - 1n) << BigInt(bits - prefix);
}

function formatIpv4(val: bigint): string {
  return [
    Number((val >> 24n) & 0xffn),
    Number((val >> 16n) & 0xffn),
    Number((val >> 8n) & 0xffn),
    Number(val & 0xffn),
  ].join(".");
}

export function normalizeCidr(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const slash = trimmed.indexOf("/");
  const addrPart = slash >= 0 ? trimmed.slice(0, slash) : trimmed;
  const prefixPart = slash >= 0 ? trimmed.slice(slash + 1) : null;
  const parsed = parseIp(addrPart);
  if (!parsed) return null;
  const maxBits = parsed.version === 4 ? 32 : 128;
  let prefix = maxBits;
  if (prefixPart !== null) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(prefixPart)) return null;
    prefix = Number(prefixPart);
    if (prefix < 0 || prefix > maxBits) return null;
  }
  const mask = maskBits(maxBits, prefix);
  const network = parsed.value & mask;
  if (parsed.version === 4) {
    return `${formatIpv4(network)}/${prefix}`;
  }
  // Keep normalized lowercase IPv6 network representation
  const groups: string[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((network >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return `${groups.join(":")}/${prefix}`;
}

export function ipMatchesCidr(ip: string | null | undefined, cidr: string): boolean {
  const parsedIp = parseIp(ip);
  if (!parsedIp) return false;
  const slash = cidr.indexOf("/");
  const addrPart = slash >= 0 ? cidr.slice(0, slash) : cidr;
  const prefixPart = slash >= 0 ? cidr.slice(slash + 1) : null;
  const parsedNet = parseIp(addrPart);
  if (!parsedNet || parsedNet.version !== parsedIp.version) return false;
  const maxBits = parsedIp.version === 4 ? 32 : 128;
  const prefix = prefixPart === null ? maxBits : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) return false;
  const mask = maskBits(maxBits, prefix);
  return (parsedIp.value & mask) === (parsedNet.value & mask);
}

export function ipMatchesAnyCidr(ip: string | null | undefined, cidrs: readonly string[] | undefined): boolean {
  if (!ip || !cidrs || cidrs.length === 0) return false;
  return cidrs.some((cidr) => ipMatchesCidr(ip, cidr));
}

export function parseAsnNumber(raw: unknown): number | null {
  if (typeof raw === "number") {
    return Number.isInteger(raw) && raw > 0 && raw <= 4_294_967_295 ? raw : null;
  }
  if (typeof raw === "string") {
    const cleaned = raw.trim().replace(/^as/i, "");
    if (!/^[1-9]\d{0,9}$/.test(cleaned)) return null;
    const value = Number(cleaned);
    return Number.isInteger(value) && value > 0 && value <= 4_294_967_295 ? value : null;
  }
  return null;
}

export function isLoopbackAuthOrigin(authBaseUrl: string | undefined): boolean {
  if (!authBaseUrl) return false;
  try {
    const parsed = new URL(authBaseUrl);
    return parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]" || parsed.hostname === "::1";
  } catch {
    return false;
  }
}

export interface CorporatePlaceCandidate {
  id: string;
  name: string;
  enabled: boolean;
  allowedCidrs?: readonly string[];
  allowedAsns?: readonly number[];
}

export interface CorporateNetworkMatch {
  matched: boolean;
  placeId: string | null;
  placeName: string | null;
  matchedBy: "cidr" | "asn" | null;
}

export function matchCorporatePlaces(
  places: readonly CorporatePlaceCandidate[],
  input: { ip?: string | null; asns?: ReadonlyArray<number | string | null | undefined> },
): CorporateNetworkMatch {
  const parsedAsns = new Set<number>();
  for (const raw of input.asns ?? []) {
    const asn = parseAsnNumber(raw);
    if (asn !== null) parsedAsns.add(asn);
  }
  for (const place of places) {
    if (!place.enabled) continue;
    if (place.allowedCidrs?.length && ipMatchesAnyCidr(input.ip, place.allowedCidrs)) {
      return { matched: true, placeId: place.id, placeName: place.name, matchedBy: "cidr" };
    }
    if (place.allowedAsns?.length && parsedAsns.size > 0 && place.allowedAsns.some((asn) => parsedAsns.has(asn))) {
      return { matched: true, placeId: place.id, placeName: place.name, matchedBy: "asn" };
    }
  }
  return { matched: false, placeId: null, placeName: null, matchedBy: null };
}

function parseJsonStringArray(raw: unknown): string[] {
  if (typeof raw !== "string" || !raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function parseJsonNumberArray(raw: unknown): number[] {
  if (typeof raw !== "string" || !raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.map((x) => parseAsnNumber(x)).filter((x): x is number => x !== null)
      : [];
  } catch {
    return [];
  }
}

export async function matchCorporateNetwork(
  env: Env,
  input: { ip?: string | null; asns?: ReadonlyArray<number | string | null | undefined>; request?: Request | null; /** Throw when the places cannot be read. */ strict?: boolean },
): Promise<CorporateNetworkMatch> {
  const ip = input.ip ?? edgeClientIp(input.request?.headers);
  const cfAsn = (input.request as unknown as { cf?: { asn?: unknown } } | null | undefined)?.cf?.asn;
  const asns = [...(input.asns ?? []), ...(cfAsn !== undefined ? [cfAsn as number | string] : [])];
  if (!ip && asns.length === 0) {
    return { matched: false, placeId: null, placeName: null, matchedBy: null };
  }
  try {
    const rows = await env.DB.prepare(
      "SELECT id, name, enabled, allowed_cidrs AS allowedCidrs, allowed_asns AS allowedAsns FROM location_places WHERE enabled = 1 ORDER BY name ASC LIMIT 200",
    ).all<{ id: string; name: string; enabled: number; allowedCidrs: string | null; allowedAsns: string | null }>();
    const candidates: CorporatePlaceCandidate[] = rows.results.map((row) => ({
      id: row.id,
      name: row.name,
      enabled: row.enabled === 1,
      allowedCidrs: parseJsonStringArray(row.allowedCidrs),
      allowedAsns: parseJsonNumberArray(row.allowedAsns),
    }));
    return matchCorporatePlaces(candidates, { ip, asns });
  } catch (error) {
    if (input.strict) throw error;
    return { matched: false, placeId: null, placeName: null, matchedBy: null };
  }
}
