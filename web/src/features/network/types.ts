/** The answers of /api/admin/network/* (src/network/routes.ts), as the screens read them. */

export type NetworkType = 'public_service' | 'datacenter' | 'mobile' | 'business' | 'education' | 'government' | 'residential' | 'isp'
export type ListState = 'clear' | 'listed' | 'policy' | 'good' | 'mixed' | 'unchecked'

export type AddressFlags = {
  vpn: boolean | null
  proxy: boolean | null
  tor: boolean | null
  datacenter: boolean | null
  abuser: boolean | null
  mobile: boolean | null
}

export type AddressSnapshot = {
  type: NetworkType | null
  provider: string | null
  asn: number | null
  asOrganization: string | null
  countryCode: string | null
  region: string | null
  city: string | null
  flags: AddressFlags
  trustScore: number | null
}

export type AddressSummary = {
  address: string
  version: 4 | 6
  lookup: (AddressSnapshot & { publicService: boolean | null }) | null
  lookupAt: string | null
  lookupFresh: boolean
  blocklists: Record<ListState, number> | null
  blocklistsAt: string | null
  signIns: number
  people: number
  lastAt: string | null
}

export type Lookup = {
  ip: string
  cidr: string | null
  range: { first: string; last: string; prefix: number } | null
  flags: AddressFlags & { residential: boolean | null; crawler: boolean | null; bogon: boolean | null; publicService: boolean | null }
  companyType: string | null
  companyName: string | null
  isp: string | null
  datacenterName: string | null
  asn: number | null
  asOrganization: string | null
  asName: string | null
  asnKind: string | null
  asnAllocated: string | null
  asnIpv4Count: number | null
  countryCode: string | null
  country: string | null
  region: string | null
  city: string | null
  registeredCountryCode: string | null
  rdns: string | null
  rpki: 'valid' | 'invalid' | 'notfound' | null
  trustScore: number | null
  abuser: { score: number | null; level: string | null; threats: string[] }
  aiVerdict: { label: string; confidence: number | null } | null
  publicService: { service: string | null; operator: string | null; type: string | null } | null
  /** One place out of all the sources (src/network/place.ts). */
  place: { countryCode: string | null; region: string | null; city: string | null; accuracyKm: number | null; unsure: boolean }
  history: {
    locations: Array<{ src: string | null; countryCode: string | null; region: string | null; city: string | null; seenAt: string }>
    asns: Array<{ asn: number | null; organization: string | null; seenAt: string }>
    companies: Array<{ name: string; type: string | null; seenAt: string }>
  }
}

export type Radar = { asn: number; available: true; human: number; bot: number; days: number } | { asn: number; available: false }
export type Heat = { supported: false } | { supported: true; index: number | null; mode: string | null; change: number | null; days: Array<{ day: string; value: number }>; peak: { day: string; value: number } | null; updatedAt: string | null }
export type BgpPeer = { asn: number; name: string | null; share: number | null; tier1: boolean | null; via: number | null }
export type Bgp = { prefix: string | null; paths: number | null; origins: BgpPeer[]; upstreams: BgpPeer[]; second: BgpPeer[]; observedAt: string | null }
export type JudgedList = { engine: string; zone: string; category: string | null; state: ListState; reasons: Array<{ key: string; code: string }> }
export type Blocklists = { supported: false } | { supported: true; checkedAt: string | null; lists: JudgedList[]; counts: Record<ListState, number> }
export type Companies = { asn: number; companies: Array<{ name: string; type: string | null; count: number | null }>; total: number | null }
export type Ping = { results: Record<string, number | null>; pending: string[] }

export type IntelKind = 'lookup' | 'radar' | 'dnsbl' | 'heat' | 'bgp' | 'asncos' | 'ping'
export type Section<T> = {
  state: 'fresh' | 'stale' | 'missing' | 'unsupported'
  fetchedAt: string | null
  checkedAt: string | null
  failure: string | null
  data: T | null
}

export type AddressReport = {
  address: string
  version: 4 | 6
  asn: number | null
  lookupOn: boolean
  pausedUntil: string | null
  checking: IntelKind[]
  sections: {
    lookup: Section<Lookup>
    radar: Section<Radar>
    dnsbl: Section<Blocklists>
    heat: Section<Heat>
    bgp: Section<Bgp>
    asncos: Section<Companies>
    ping: Section<Ping>
  }
  signIns: {
    total: number
    people: number
    firstAt: string | null
    recent: Array<{ loginId: string; userId: string; at: string; method: string | null; device: string; name: string | null; email: string | null }>
  }
  known: Array<{ from: string; to: string; signIns: number; snapshot: AddressSnapshot }>
}
