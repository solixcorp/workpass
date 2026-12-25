/**
 * What a blocklist answer means. A DNS blocklist answers with an address in
 * 127.0.0.0/8, and each list gives those codes its own meaning: Spamhaus ZEN
 * 127.0.0.11 is the policy list of home and dynamic addresses (PBL) that should
 * not send mail directly, which is normal for a home connection, while
 * 127.0.0.2 is a spam source (SBL). 127.255.255.x is an error (the query was
 * refused), and a list that answered SERVFAIL, timed out or said anything else
 * could not be checked; that is never the same as "not listed".
 *
 * Sources: Spamhaus "DNSBL Usage" FAQ and zone documentation; DroneBL
 * /docs/howtouse and /breakdown; JunkEmailFilter (Hostkarma) "Spam DNS Lists".
 * The other lists answer 127.0.0.2 for a listing.
 */

import type { DnsblEntry } from "./ip-intel-source";

export type ListState = "clear" | "listed" | "policy" | "good" | "mixed" | "unchecked";
export interface JudgedList {
  engine: string;
  zone: string;
  category: string | null;
  state: ListState;
  /** What each code says, by a fixed key; `unknown` keeps the code itself. */
  reasons: Array<{ key: string; code: string }>;
}

const SPAMHAUS: Record<string, { key: string; state: ListState }> = {
  "127.0.0.2": { key: "spamhaus_sbl", state: "listed" },
  "127.0.0.3": { key: "spamhaus_css", state: "listed" },
  "127.0.0.4": { key: "spamhaus_xbl", state: "listed" },
  "127.0.0.5": { key: "spamhaus_xbl", state: "listed" },
  "127.0.0.6": { key: "spamhaus_xbl", state: "listed" },
  "127.0.0.7": { key: "spamhaus_xbl", state: "listed" },
  "127.0.0.9": { key: "spamhaus_drop", state: "listed" },
  "127.0.0.10": { key: "spamhaus_pbl_isp", state: "policy" },
  "127.0.0.11": { key: "spamhaus_pbl", state: "policy" },
  "127.0.0.30": { key: "spamhaus_bcl", state: "listed" },
};
const SPAMHAUS_ERRORS: Record<string, string> = {
  "127.255.255.252": "spamhaus_typo",
  "127.255.255.254": "spamhaus_public_resolver",
  "127.255.255.255": "spamhaus_too_many",
};
const DRONEBL = new Set([1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 255]);
const HOSTKARMA: Record<string, { key: string; state: ListState }> = {
  "127.0.0.1": { key: "hostkarma_white", state: "good" },
  "127.0.0.2": { key: "hostkarma_black", state: "listed" },
  "127.0.0.3": { key: "hostkarma_yellow", state: "mixed" },
  "127.0.0.4": { key: "hostkarma_brown", state: "listed" },
  "127.0.0.5": { key: "hostkarma_nobl", state: "good" },
};

const ORDER: ListState[] = ["unchecked", "clear", "good", "policy", "mixed", "listed"];
const worst = (states: ListState[]): ListState => states.reduce((a, b) => (ORDER.indexOf(b) > ORDER.indexOf(a) ? b : a), "clear");

function judgeCode(zone: string, code: string): { key: string; state: ListState } {
  if (code.startsWith("127.255.255.")) return { key: SPAMHAUS_ERRORS[code] && zone.endsWith("spamhaus.org") ? SPAMHAUS_ERRORS[code] : "query_error", state: "unchecked" };
  if (!code.startsWith("127.")) return { key: "not_an_answer", state: "unchecked" };
  if (zone.endsWith("spamhaus.org")) return SPAMHAUS[code] ?? { key: "unknown", state: "listed" };
  if (zone === "hostkarma.junkemailfilter.com") {
    // 127.0.1.x and 127.0.2.x tell how the sender ends a mail session and how long it has been seen: not a listing.
    if (code.startsWith("127.0.1.") || code.startsWith("127.0.2.")) return { key: "hostkarma_info", state: "clear" };
    return HOSTKARMA[code] ?? { key: "unknown", state: "listed" };
  }
  if (zone === "dnsbl.dronebl.org") {
    const last = Number(code.split(".")[3]);
    return code.startsWith("127.0.0.") && DRONEBL.has(last) ? { key: `dronebl_${last}`, state: "listed" } : { key: "unknown", state: "listed" };
  }
  return code === "127.0.0.2" ? { key: "listed", state: "listed" } : { key: "unknown", state: "listed" };
}

export function judgeList(entry: DnsblEntry): JudgedList {
  const base = { engine: entry.engine, zone: entry.zone, category: entry.category };
  if (entry.status === "nxdomain") return { ...base, state: "clear", reasons: [] };
  if (entry.status !== "ok" && entry.status !== "noerror") return { ...base, state: "unchecked", reasons: [] };
  if (!entry.codes.length) return { ...base, state: entry.listed === true ? "listed" : "clear", reasons: [] };
  const judged = entry.codes.map((code) => ({ code, ...judgeCode(entry.zone, code) }));
  // A refusal among real answers still means the list did not really answer.
  const state = judged.some((item) => item.state === "unchecked") ? "unchecked" : worst(judged.map((item) => item.state));
  return { ...base, state, reasons: judged.map(({ key, code }) => ({ key, code })) };
}

export function judgeLists(entries: readonly DnsblEntry[]): { lists: JudgedList[]; counts: Record<ListState, number> } {
  const lists = entries.map(judgeList);
  const counts = { clear: 0, listed: 0, policy: 0, good: 0, mixed: 0, unchecked: 0 } satisfies Record<ListState, number>;
  for (const list of lists) counts[list.state] += 1;
  return { lists, counts };
}
