import { normalizeCidr, parseIp } from "../security/cidr";
import type { Place } from "../security/location-policy";

/** Compiling IPv4/IPv6 ranges once keeps the SQL comparison exact, including partial-word prefixes. */
export function auditNetworkRanges(places: Place[]): string {
  const asns = new Set(places.flatMap((place) => place.allowedAsns ?? []));
  const ranges = places.flatMap((place) => (place.allowedCidrs ?? []).flatMap((cidr) => {
    const normalized = normalizeCidr(cidr);
    if (!normalized) return [];
    const [address, prefix] = normalized.split("/");
    const ip = parseIp(address);
    if (!ip) return [];
    const width = ip.version === 4 ? 8 : 32;
    const top = ip.value + (1n << BigInt(width * 4 - Number(prefix))) - 1n;
    const key = (value: bigint) => `${ip.version}:${value.toString(16).padStart(width, "0")}`;
    return [[key(ip.value), key(top)]];
  }));
  return JSON.stringify({ asns: [...asns], ranges });
}

/** Produce the same padded hexadecimal key from an event's address, including addresses on legacy rows. */
const IP_KEY_SQL = `(
  WITH words AS (
    SELECT key, value AS word FROM json_each('[' || replace(json_quote(trim(replace(lower(audit_events.client_ip), '::', ':~:'), ':')), ':', '\",\"') || ']')
  ), parts AS (
    SELECT key, CASE
      WHEN instr(word, '.') THEN (
        SELECT CASE WHEN COUNT(*) = 4 AND SUM(value NOT GLOB '*[^0-9]*' AND length(value) BETWEEN 1 AND 3 AND CAST(value AS INT) <= 255) = 4
                    THEN group_concat(printf('%02x', CAST(value AS INT)), '') END
        FROM json_each('[' || replace(json_quote(word), '.', '\",\"') || ']')
      )
      WHEN word = '~' THEN substr('00000000000000000000000000000000', 1, max(0, 9 - (SELECT COUNT(*) FROM words) - EXISTS (SELECT 1 FROM words WHERE instr(word, '.'))) * 4)
      WHEN word NOT GLOB '*[^0-9a-f]*' AND length(word) BETWEEN 1 AND 4 THEN substr('0000' || word, -4)
    END AS hex FROM words
  ), full_address AS (
    SELECT CASE WHEN COUNT(*) = COUNT(hex) THEN group_concat(hex, '') END AS hex
    FROM (SELECT hex FROM parts ORDER BY key)
  )
  SELECT CASE
    WHEN instr(audit_events.client_ip, ':') = 0 AND length(hex) = 8 THEN '4:' || hex
    WHEN length(hex) = 32 AND substr(hex, 1, 24) = '00000000000000000000ffff' THEN '4:' || substr(hex, 25)
    WHEN length(hex) = 32 THEN '6:' || hex
  END FROM full_address
)`;

export const AUDIT_NETWORK_JOIN = "CROSS JOIN (SELECT ? AS data) AS audit_network_ranges";

export const AUDIT_NETWORK_SQL = `CASE WHEN audit_events.client_ip IS NULL THEN NULL WHEN EXISTS (
  SELECT 1 FROM json_each(audit_network_ranges.data, '$.asns')
  WHERE lower(trim(CASE WHEN json_valid(audit_events.event_context) THEN json_extract(audit_events.event_context, '$.geo.asn') END))
    IN (CAST(value AS TEXT), 'as' || value)
) OR EXISTS (
  SELECT 1 FROM json_each(audit_network_ranges.data, '$.ranges')
  WHERE ${IP_KEY_SQL} BETWEEN json_extract(value, '$[0]') AND json_extract(value, '$[1]')
) THEN 'company' ELSE 'outside' END`;
