import type { Env } from "../env";

/** The network (autonomous system) an address belongs to: its number, and the company's name when it was recorded. */
export interface NetworkOwner { asn: number; organization: string | null }

/**
 * Networks of addresses this person used, from their own audited requests. Sign-ins recorded before the
 * network was kept with them, and sessions without a linked sign-in, find it here.
 */
export async function networksOfAddresses(env: Env, userId: string, addresses: readonly (string | null)[]): Promise<Map<string, NetworkOwner>> {
  const unique = [...new Set(addresses.filter((ip): ip is string => Boolean(ip)))].slice(0, 100);
  const found = new Map<string, NetworkOwner>();
  if (!unique.length) return found;
  const rows = await env.DB.prepare(
    `SELECT client_ip AS ip, json_extract(event_context, '$.geo.asn') AS asn, MAX(json_extract(event_context, '$.geo.asOrganization')) AS organization
     FROM audit_events
     WHERE actor_user_id = ? AND occurred_at >= ? AND client_ip IN (SELECT value FROM json_each(?))
       AND json_valid(event_context) AND json_extract(event_context, '$.geo.asn') IS NOT NULL
       AND json_extract(event_context, '$.impersonatedBy') IS NULL
       AND COALESCE(json_extract(event_context, '$.serverRequest'), 0) = 0
     GROUP BY client_ip, asn`,
  ).bind(userId, new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString(), JSON.stringify(unique))
    .all<{ ip: string; asn: string | number; organization: string | null }>().catch(() => ({ results: [] }));
  for (const row of rows.results) {
    const asn = Number(row.asn);
    if (Number.isSafeInteger(asn) && asn > 0 && !found.get(row.ip)?.organization) found.set(row.ip, { asn, organization: row.organization });
  }
  return found;
}
