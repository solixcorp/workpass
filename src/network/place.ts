/** One place out of the several the sources name: what most of them agree on, and no closer than they agree. */

import type { GeoSource } from "./ip-intel-source";

export interface Place {
  countryCode: string | null;
  region: string | null;
  city: string | null;
  /** How far off it may be, where a source for this very place says so. */
  accuracyKm: number | null;
  /** The sources name different cities and none has more votes: only the region or country is said. */
  unsure: boolean;
}

/** Names compared loosely: "Suwon-si" and "Suwon-si (Yeongtong-gu)" are one city. */
const key = (name: string | null) => (name ?? "").toLowerCase().replace(/\(.*?\)/g, "").trim().replace(/[-\s](si|gun|gu|do|shi|city)$/i, "").replace(/[^\p{L}\p{N}]/gu, "");

/** The value most entries have; null when none has one or two are level. */
function leading(entries: GeoSource[], read: (entry: GeoSource) => string | null): { key: string | null; level: boolean } {
  const votes = new Map<string, number>();
  for (const entry of entries) {
    const value = key(read(entry));
    if (value) votes.set(value, (votes.get(value) ?? 0) + 1);
  }
  const [first, second] = [...votes].sort((a, b) => b[1] - a[1]);
  const level = !!first && !!second && first[1] === second[1];
  return { key: first && !level ? first[0] : null, level };
}

const plain = (name: string | null) => name?.replace(/\s*\(.*?\)\s*/g, " ").trim() || null;

export function mergePlace(lookup: { geo: GeoSource[]; countryCode: string | null; region: string | null; city: string | null }): Place {
  if (!lookup.geo.length) return { countryCode: lookup.countryCode, region: lookup.region, city: lookup.city, accuracyKm: null, unsure: false };
  const country = leading(lookup.geo, (entry) => entry.countryCode);
  const countryCode = country.key?.toUpperCase() ?? (country.level ? null : lookup.countryCode);
  if (!countryCode) return { countryCode: null, region: null, city: null, accuracyKm: null, unsure: true };
  const here = lookup.geo.filter((entry) => entry.countryCode === countryCode);
  const city = leading(here, (entry) => entry.city);
  if (city.key) {
    const same = here.filter((entry) => key(entry.city) === city.key);
    const accuracies = same.map((entry) => entry.accuracyKm).filter((value): value is number => value !== null);
    return {
      countryCode, region: same.find((entry) => entry.region)?.region ?? null, city: plain(same[0]!.city),
      accuracyKm: accuracies.length ? Math.max(...accuracies) : null, unsure: false,
    };
  }
  const region = leading(here, (entry) => entry.region);
  return { countryCode, region: region.key ? here.find((entry) => key(entry.region) === region.key)!.region : null, city: null, accuracyKm: null, unsure: city.level };
}
