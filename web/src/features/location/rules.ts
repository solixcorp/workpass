/** 로그인 위치 without its screens: what is in force, what a change would do to people, and what a place's form sends. */

import type { LocationView, Place, Policy, Verdict } from './types'

export const DEFAULTS = { networkMarginKm: 30, maxAccuracyM: 1000, corroborationKm: 40 }

export const distance = (meters: number) => (meters >= 1000 ? `${(meters / 1000).toLocaleString('ko-KR', { maximumFractionDigits: 1 })}km` : `${Math.round(meters)}m`)

/** "본사, 공장 외 3곳" */
export const placeNames = (places: readonly { name: string }[], limit = 3) =>
  places.length > limit ? `${places.slice(0, limit).map((place) => place.name).join(', ')} 외 ${places.length - limit}곳` : places.map((place) => place.name).join(', ')

const enabled = (view: LocationView) => view.places.filter((place) => place.enabled)

/** Who can sign in from where, as far as the chosen mode below it does not say so already. */
export function inForce(view: LocationView): { text: string; warn: boolean } | null {
  const open = enabled(view)
  const blockedApps = view.appRules?.filter((rule) => rule.mode === 'enforce').length ?? 0
  const apps = blockedApps ? `앱 ${blockedApps}개는 정한 장소에서만 열려요.` : ''
  const said = (text: string, warn = false) => (text || apps ? { text: [text, apps].filter(Boolean).join(' '), warn } : null)
  if (view.policy.mode === 'off') return said('')
  if (open.length === 0) return said('켜 둔 장소가 없어서 지금은 어디서나 로그인할 수 있어요.', true)
  if (view.policy.mode === 'observe') return said('')
  return said(`지금은 ${placeNames(open)}에서만 로그인할 수 있어요.`)
}

/** How the administrator's own connection does; null while nothing is checked. */
export function ownConnection(verdict: Verdict): { text: string; good: boolean } | null {
  const place = verdict.placeName ?? '허용한 장소'
  if (verdict.method === 'off') return null
  if (verdict.method === 'exempt') return { good: true, text: '예외 그룹에 있어서 어디서나 로그인할 수 있어요.' }
  if (verdict.method === 'corporate') return { good: true, text: `${place}의 회사 네트워크로 접속 중이에요.` }
  if (verdict.method === 'network' || verdict.method === 'browser') return { good: true, text: `${place} 안에서 접속 중이에요.` }
  if (verdict.reason === 'no_places') return verdict.pass ? null : { good: false, text: '내 그룹에 정해진 장소가 모두 꺼져 있어요.' }
  if (verdict.reason === 'outside') {
    return { good: false, text: `허용한 장소 밖에서 접속 중이에요.${verdict.placeName && verdict.distanceM !== null ? ` ${verdict.placeName}에서 ${distance(verdict.distanceM)} 떨어져 있어요.` : ''}` }
  }
  return { good: false, text: verdict.reason === 'no_signal' ? '이 접속의 위치를 알 수 없어요.' : '아직 위치를 확인하지 않았어요.' }
}

/** Where the connection seems to be and its address, as far as the server knows them. */
export function connectionText({ city, country, ip, asn, loopback }: LocationView['edge']): string {
  if (loopback) return `개발 환경이라 실제 접속 IP를 알 수 없어요 (${ip}).`
  return [[city, country].filter(Boolean).join(', '), ip ? `IP ${ip}` : '', asn != null ? `AS${asn}` : ''].filter(Boolean).join(' · ')
}

const groupName = (rule: NonNullable<LocationView['groupRules']>[number]) => rule.groupName ?? '삭제된 그룹'
const appName = (rule: NonNullable<LocationView['appRules']>[number]) => rule.applicationName ?? '삭제된 앱'

/** Why these places cannot all go, or null: the server keeps one place on while sign-ins are held to places. */
export function lastPlaces(view: LocationView, ids: readonly string[]): string | null {
  const open = enabled(view)
  if (view.policy.mode !== 'enforce' || !open.length || open.some((place) => !ids.includes(place.id))) return null
  return '로그인 제한을 적용하는 동안에는 켜 둔 장소가 하나는 있어야 해요. 다른 장소를 먼저 켜거나 로그인 제한을 꺼 주세요.'
}

/** What happens to people when places are turned off or deleted; empty when nobody notices. */
export function placeLoss(view: LocationView, ids: readonly string[], how: 'off' | 'delete'): string[] {
  const gone = new Set(ids)
  const wasOpen = enabled(view).some((place) => gone.has(place.id))
  const left = enabled(view).filter((place) => !gone.has(place.id)).map((place) => place.id)
  const enforced = view.policy.mode === 'enforce'
  const effects: string[] = []
  if (enforced && wasOpen) effects.push('이곳에서는 더 이상 로그인할 수 없어요.')

  const groups = view.groupRules ?? []
  const apps = view.appRules ?? []
  const emptied = (rule: { placeIds: string[] }) => rule.placeIds.some((id) => gone.has(id)) && !rule.placeIds.some((id) => left.includes(id))
  if (how === 'delete') {
    // Deleting takes the place out of every rule, and a rule left without one goes with it.
    const alone = (rule: { placeIds: string[] }) => rule.placeIds.every((id) => gone.has(id))
    const freedGroups = groups.filter(alone).map(groupName)
    const freedApps = apps.filter(alone).map(appName)
    if (freedGroups.length) effects.push(`이 그룹의 규칙도 없어져서 다른 사람들과 같은 장소를 쓰게 돼요: ${freedGroups.join(', ')}`)
    if (freedApps.length) effects.push(`이 앱의 규칙도 없어져서 어디서나 열 수 있게 돼요: ${freedApps.join(', ')}`)
  }
  // A rule that keeps only places that are off lets nobody through.
  const survives = (rule: { placeIds: string[] }) => how === 'off' || rule.placeIds.some((id) => !gone.has(id))
  const lockedGroups = enforced ? groups.filter((rule) => emptied(rule) && survives(rule)).map(groupName) : []
  const lockedApps = apps.filter((rule) => rule.mode === 'enforce' && emptied(rule) && survives(rule)).map(appName)
  if (lockedGroups.length) effects.push(`이 그룹은 로그인할 수 없게 돼요: ${lockedGroups.join(', ')}`)
  if (lockedApps.length) effects.push(`이 앱은 아무 데서도 열 수 없게 돼요: ${lockedApps.join(', ')}`)
  return effects
}

/** A rule whose places are all off: it lets nobody through once it is in force. */
export const ruleIsShut = (view: LocationView, placeIds: readonly string[]) => !view.places.some((place) => place.enabled && placeIds.includes(place.id))

/** Whether another way of finding the position can keep out people who get in now. */
export const narrowsSignal = (policy: Policy, next: Policy['signal']) => policy.mode === 'enforce' && next !== 'network_or_browser' && next !== policy.signal

// The form of a place

/** "37.5665, 126.9780" as maps copy it, or the address of a map that has it. */
export function parseCoordinates(text: string): { latitude: number; longitude: number } | null {
  const number = '(-?\\d{1,3}(?:\\.\\d+)?)'
  const match =
    new RegExp(`^\\s*\\(?${number}\\s*[,\\s]\\s*${number}\\)?\\s*$`).exec(text) ??
    new RegExp(`^https://\\S*(?:/@|[?&](?:q|ll|query)=)${number}(?:,|%2C)${number}`, 'i').exec(text.trim()) ??
    new RegExp(`^https://\\S*#map=[\\d.]+/${number}/${number}`).exec(text.trim())
  if (!match) return null
  const [latitude, longitude] = [Number(match[1]), Number(match[2])]
  return Math.abs(latitude) <= 90 && Math.abs(longitude) <= 180 ? { latitude, longitude } : null
}

export const RADII = [
  { value: '200', label: '건물 하나', about: '200m' },
  { value: '500', label: '건물 여러 채', about: '500m' },
  { value: '2000', label: '동네', about: '2km' },
  { value: '20000', label: '도시', about: '20km' },
] as const

const tokens = (text: string) => text.split(/[,\s]+/).filter(Boolean)

function ipRange(text: string): { bits: number; prefix: number; octets: number[] | null } | null {
  const [address = '', prefix, ...rest] = text.split('/')
  if (rest.length) return null
  let octets: number[] | null = null
  if (address.includes(':')) {
    if (!/^[\da-f:.]+$/i.test(address)) return null
    try {
      new URL(`http://[${address}]/`)
    } catch {
      return null
    }
  } else {
    const parts = address.split('.')
    if (parts.length !== 4 || parts.some((part) => !/^(?:0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return null
    octets = parts.map(Number)
  }
  const bits = octets ? 32 : 128
  if (prefix !== undefined && !(/^(?:0|[1-9]\d{0,2})$/.test(prefix) && Number(prefix) <= bits)) return null
  return { bits, prefix: prefix === undefined ? bits : Number(prefix), octets }
}

/** Addresses only used inside a network. The server never sees one, so it can match nobody. */
function isPrivate(text: string): boolean {
  const range = ipRange(text)
  if (!range) return false
  if (!range.octets) return /^(?:f[cd]|fe[89ab]|::1(?:\/|$))/i.test(text)
  const [a = 0, b = 0] = range.octets
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)
}

export const isPublicIp = (ip: string | null | undefined): ip is string => Boolean(ip) && ipRange(ip!) !== null && !ip!.includes('/') && !isPrivate(ip!)

/** Whether what was typed already has this address in it. */
export function coversIp(text: string, ip: string): boolean {
  const own = ipRange(ip)?.octets
  const bits = (octets: number[]) => octets.reduce((value, octet) => value * 256 + octet, 0)
  return tokens(text).some((entry) => {
    const range = ipRange(entry)
    if (!own || !range?.octets) return entry.split('/')[0]!.toLowerCase() === ip.toLowerCase()
    const size = 2 ** (32 - range.prefix)
    return Math.floor(bits(own) / size) === Math.floor(bits(range.octets) / size)
  })
}

/** What to look at again in the addresses typed; null when there is nothing. They can be saved all the same. */
export function rangeWarning(text: string): string | null {
  const valid = tokens(text).filter((entry) => ipRange(entry))
  const inside = valid.find(isPrivate)
  if (inside) return `${inside}는 사내에서만 쓰는 IP라서 맞는 접속이 없어요. 인터넷에서 보이는 IP를 넣어 주세요.`
  const wide = valid.find((entry) => {
    const { bits, prefix } = ipRange(entry)!
    return bits === 32 ? prefix < 24 : prefix < 48
  })
  if (!wide) return null
  const { bits, prefix } = ipRange(wide)!
  return bits === 32 ? `${wide}에는 IP가 ${(2 ** (32 - prefix)).toLocaleString('ko-KR')}개 들어 있어요. 모두 회사 것인지 확인해 주세요.` : `${wide}는 아주 넓은 범위예요. 모두 회사 것인지 확인해 주세요.`
}

export type PlaceDraft = { name: string; position: string; radiusM: string; cidrs: string; asns: string }
export type PlaceField = keyof PlaceDraft
export type PlaceBody = Omit<Place, 'id'>

export function placeDraft(place: Place | null): PlaceDraft {
  return {
    name: place?.name ?? '',
    position: place ? `${place.latitude}, ${place.longitude}` : '',
    radiusM: String(place?.radiusM ?? 500),
    cidrs: (place?.allowedCidrs ?? []).join(', '),
    asns: (place?.allowedAsns ?? []).join(', '),
  }
}

/** What is saved for a filled-in place, or the first thing to put right. */
export function preparePlace(draft: PlaceDraft, place: Place | null): { problem: { field: PlaceField; text: string }; body: null } | { problem: null; body: PlaceBody } {
  const stop = (field: PlaceField, text: string) => ({ problem: { field, text }, body: null })
  if (!draft.name.trim()) return stop('name', '이름을 입력해 주세요.')
  const position = parseCoordinates(draft.position)
  if (!position) return stop('position', '37.5665, 126.9780처럼 위도와 경도를 입력해 주세요.')
  const radiusM = Number(draft.radiusM)
  if (!draft.radiusM.trim() || !Number.isInteger(radiusM) || radiusM < 50 || radiusM > 500_000) return stop('radiusM', '50m에서 500,000m 사이로 입력해 주세요.')
  const allowedCidrs = tokens(draft.cidrs)
  const wrong = allowedCidrs.find((entry) => !ipRange(entry))
  if (wrong) return stop('cidrs', `IP가 아닌 값이 있어요: ${wrong}. 203.0.113.10이나 203.0.113.0/24처럼 입력해 주세요.`)
  const numbers = tokens(draft.asns)
  if (numbers.some((entry) => !/^(?:as)?[1-9]\d{0,9}$/i.test(entry) || Number(entry.replace(/^as/i, '')) > 4_294_967_295)) return stop('asns', 'AS64496처럼 번호를 입력해 주세요.')
  return { problem: null, body: { name: draft.name.trim(), ...position, radiusM, enabled: place?.enabled ?? true, allowedCidrs, allowedAsns: numbers.map((entry) => Number(entry.replace(/^as/i, ''))) } }
}
