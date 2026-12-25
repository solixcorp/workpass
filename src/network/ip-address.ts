/**
 * Which addresses may be looked up at the outside IP information service: only
 * public ones, in one canonical spelling. The address a request names is parsed
 * here and the service's path is built from what was parsed, never from the text.
 */

import { parseIp } from "../security/cidr";

export type AddressRefusal =
  | "invalid" | "unspecified" | "loopback" | "private" | "shared" | "link_local"
  | "documentation" | "benchmark" | "multicast" | "unique_local" | "reserved" | "special";

export type CheckedAddress =
  | { ok: true; address: string; version: 4 | 6; value: bigint }
  | { ok: false; reason: AddressRefusal };

type Range = readonly [network: bigint, prefix: number, reason: AddressRefusal];

const v4 = (text: string): bigint => text.split(".").reduce((value, part) => (value << 8n) | BigInt(Number(part)), 0n);

// RFC 6890 and its successors: everything here is not a host on the public Internet.
const IPV4_RANGES: Range[] = [
  [v4("0.0.0.0"), 8, "unspecified"],
  [v4("10.0.0.0"), 8, "private"],
  [v4("100.64.0.0"), 10, "shared"],
  [v4("127.0.0.0"), 8, "loopback"],
  [v4("169.254.0.0"), 16, "link_local"],
  [v4("172.16.0.0"), 12, "private"],
  [v4("192.0.0.0"), 24, "special"],
  [v4("192.0.2.0"), 24, "documentation"],
  [v4("192.88.99.0"), 24, "special"],
  [v4("192.168.0.0"), 16, "private"],
  [v4("198.18.0.0"), 15, "benchmark"],
  [v4("198.51.100.0"), 24, "documentation"],
  [v4("203.0.113.0"), 24, "documentation"],
  [v4("224.0.0.0"), 4, "multicast"],
  [v4("240.0.0.0"), 4, "reserved"],
];

const v6 = (hextets: number[]): bigint => hextets.reduce((value, part) => (value << 16n) | BigInt(part), 0n) << BigInt(16 * (8 - hextets.length));

// Only global unicast (2000::/3) is looked up; inside it these are not one host's address.
const IPV6_RANGES: Range[] = [
  [v6([0x2001, 0x0db8]), 32, "documentation"],
  [v6([0x3fff]), 20, "documentation"],
  [v6([0x2001]), 23, "special"],
  [v6([0x2002]), 16, "special"],
];

function within(value: bigint, bits: number, [network, prefix]: Range): boolean {
  const shift = BigInt(bits - prefix);
  return value >> shift === network >> shift;
}

/** RFC 5952: lower case, no leading zeros, the longest run of two or more zero groups as `::` (the first of equals). */
export function formatIpv6(value: bigint): string {
  const groups = Array.from({ length: 8 }, (_, index) => Number((value >> BigInt(16 * (7 - index))) & 0xffffn));
  let bestStart = -1;
  let bestLength = 1;
  for (let start = 0; start < 8;) {
    if (groups[start] !== 0) { start += 1; continue; }
    let end = start;
    while (end < 8 && groups[end] === 0) end += 1;
    if (end - start > bestLength) { bestStart = start; bestLength = end - start; }
    start = end;
  }
  const hex = groups.map((group) => group.toString(16));
  if (bestStart < 0) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
}

function formatIpv4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => Number((value >> shift) & 0xffn)).join(".");
}

/** The address in its one spelling, or why it is not looked up. IPv4-mapped IPv6 is read as the IPv4 address it carries. */
export function checkPublicAddress(raw: unknown): CheckedAddress {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 64 || /[^0-9A-Fa-f.:]/.test(raw)) return { ok: false, reason: "invalid" };
  const parsed = parseIp(raw);
  if (!parsed) return { ok: false, reason: "invalid" };
  if (parsed.version === 4) {
    const range = IPV4_RANGES.find((entry) => within(parsed.value, 32, entry));
    if (range) return { ok: false, reason: range[2] };
    return { ok: true, address: formatIpv4(parsed.value), version: 4, value: parsed.value };
  }
  const value = parsed.value;
  if (value === 0n) return { ok: false, reason: "unspecified" };
  if (value === 1n) return { ok: false, reason: "loopback" };
  if (value >> 118n === 0x3fan) return { ok: false, reason: "link_local" };
  if (value >> 121n === 0x7en) return { ok: false, reason: "unique_local" };
  if (value >> 120n === 0xffn) return { ok: false, reason: "multicast" };
  if (value >> 125n !== 1n) return { ok: false, reason: "reserved" };
  const range = IPV6_RANGES.find((entry) => within(value, 128, entry));
  if (range) return { ok: false, reason: range[2] };
  return { ok: true, address: formatIpv6(value), version: 6, value };
}

/** The spellings a stored row may have used for the same address: as checked, and as given. */
export function addressSpellings(raw: string, checked: string): string[] {
  return [...new Set([checked, raw.trim(), raw.trim().toLowerCase()])].filter(Boolean);
}
