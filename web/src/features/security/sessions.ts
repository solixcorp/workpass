import type { DeviceSession, SignedOutDevice } from './lists'

/** How the devices of an account are ordered, grouped and worded. */

export type SessionGroup = {
  /** Stays the same while the same browser is signed in (and, for a sign-in from before browsers were told apart, at the same place), so picks survive a refetch. */
  key: string
  current: boolean
  name: string
  place: string
  /** Newest activity first. */
  sessions: DeviceSession[]
  lastActive: string
  /** Only what is worth saying: a sign-in with nothing wrong has no risk to show. */
  risk: 'review' | 'risky' | null
  trusted: boolean
  /** The newest sign-in of the group that may be trusted. */
  trustable: DeviceSession | null
}

export const activeAt = (session: Pick<DeviceSession, 'updatedAt' | 'createdAt'>) => session.updatedAt ?? session.createdAt

export const deviceName = (label: string) => label.replace('Mac OS X', 'macOS')

const regions = new Intl.DisplayNames(['ko'], { type: 'region' })

export function countryName(code: string): string {
  try {
    return regions.of(code) ?? code
  } catch {
    return code
  }
}

/** The country a place written as "Suwon-si, Gyeonggi-do, KR" ends with. */
export const countryOf = (place: string | null | undefined): string | null => /(?:^|, )([A-Z]{2})$/.exec(place ?? '')?.[1] ?? null

/** "Suwon-si, Gyeonggi-do, KR" with the country by its name. */
export const namedPlace = (place: string): string => place.replace(/(^|, )([A-Z]{2})$/, (_, before: string, code: string) => before + countryName(code))

/** "Suwon-si, 대한민국": the city and the country, without the region between them. */
export function shortPlace(location: DeviceSession['location']): string {
  if (!location) return ''
  return [location.city ?? location.region, location.country && countryName(location.country)].filter(Boolean).join(', ')
}

/** "Suwon-si, Gyeonggi-do, 대한민국": all that is known of the place, a city named like its region once. */
export function fullPlace(location: DeviceSession['location']): string {
  if (!location) return ''
  return [...new Set([location.city, location.region, location.country && countryName(location.country)])].filter(Boolean).join(', ')
}

export const riskOf = ({ trust }: { trust: Pick<DeviceSession['trust'], 'level'> }) => (trust.level === 'risky' || trust.level === 'review' ? trust.level : null)

/** What a sign-out leaves behind, and where that is ended. */
export const APPS_STAY = '앱에 이미 연결해 둔 로그인은 남을 수 있어요. 의심스러우면 보안의 ‘연결된 앱’에서 연결을 해제하세요.'

const worse = (a: SessionGroup['risk'], b: SessionGroup['risk']) => (a === 'risky' || b === 'risky' ? 'risky' : (a ?? b))

/**
 * This device first; then the other devices by last activity. The sign-ins of one browser are one device
 * wherever they were made: it shows its newest place and the worst warning of any of them. A sign-in from
 * before browsers were told apart (no `device`) is grouped as before, by browser name and place unless one
 * has a warning or a trust the others do not, and never with a known browser.
 */
export function groupSessions(sessions: readonly DeviceSession[]): SessionGroup[] {
  const groups = new Map<string, SessionGroup>()
  const sorted = [...sessions].sort((a, b) => Number(b.current) - Number(a.current) || Date.parse(activeAt(b)) - Date.parse(activeAt(a)))
  for (const session of sorted) {
    const place = shortPlace(session.location) || session.ipAddress || ''
    const key = session.device
      ? `device:${session.device}`
      : session.current
        ? `current:${session.id}`
        : [session.label, place, riskOf(session) ?? '', session.trust.trusted ? 'trusted' : ''].join('|')
    const group = groups.get(key)
    if (group) {
      group.sessions.push(session)
      group.current ||= session.current
      group.risk = worse(group.risk, riskOf(session))
      group.trusted ||= session.trust.trusted
      if (!group.trustable && session.trust.canTrust) group.trustable = session
      continue
    }
    groups.set(key, {
      key,
      current: session.current,
      name: deviceName(session.label),
      place,
      sessions: [session],
      lastActive: activeAt(session),
      risk: riskOf(session),
      trusted: session.trust.trusted,
      trustable: session.trust.canTrust ? session : null,
    })
  }
  return [...groups.values()]
}

export type KindKey = 'mac' | 'windows' | 'ios' | 'android' | 'linux' | 'other'

export const KIND_NAME: Record<KindKey, string> = { mac: 'Mac', windows: 'Windows', ios: 'iPhone·iPad', android: 'Android', linux: 'Linux', other: '알 수 없는 기기' }

/** The kind of device by the operating system the server read (src/users/device.ts). */
export function kindOf(os: string): KindKey {
  if (os === 'Mac OS X') return 'mac'
  if (os === 'iOS') return 'ios'
  return os === 'Windows' || os === 'Android' || os === 'Linux' ? (os.toLowerCase() as KindKey) : 'other'
}

/** One device in the lists: a group of sign-ins, or one that is signed out (`group` is null). */
export type Device = {
  /** What its page is opened by: its newest sign-in. */
  id: string
  kind: KindKey
  name: string
  place: string
  lastAt: string
  firstSeenAt: string
  current: boolean
  trusted: boolean
  risk: SessionGroup['risk']
  apps: string[]
  group: SessionGroup | null
  /** The sign-in its address, network and risk are read from. */
  newest: DeviceSession | SignedOutDevice
  /** Another device in the list has the same name and place: its row says more to tell them apart. */
  twin: boolean
}

/** Every device, signed in first; both parts keep the order of their last activity. */
export function devicesOf({ sessions, signedOut }: { sessions: readonly DeviceSession[]; signedOut: readonly SignedOutDevice[] }): Device[] {
  const devices: Device[] = [
    ...groupSessions(sessions).map((group): Device => {
      const newest = group.sessions[0]!
      return {
        id: newest.id,
        kind: kindOf(newest.os),
        name: group.name,
        place: group.place,
        lastAt: group.lastActive,
        firstSeenAt: group.sessions.reduce((first, session) => (Date.parse(session.firstSeenAt) < Date.parse(first) ? session.firstSeenAt : first), newest.firstSeenAt),
        current: group.current,
        trusted: group.trusted,
        risk: group.risk,
        apps: [...new Set(group.sessions.flatMap((session) => session.apps))].sort((a, b) => a.localeCompare(b, 'ko')),
        group,
        newest,
        twin: false,
      }
    }),
    ...signedOut.map(
      (entry): Device => ({
        id: entry.id,
        kind: kindOf(entry.os),
        name: deviceName(entry.label),
        place: shortPlace(entry.location) || entry.ipAddress || '',
        lastAt: entry.lastAt,
        firstSeenAt: entry.firstSeenAt,
        current: false,
        trusted: false,
        risk: riskOf(entry),
        apps: [],
        group: null,
        newest: entry,
        twin: false,
      }),
    ),
  ]
  const named = (device: Device) => `${device.name}|${device.place}`
  const seen = new Map<string, number>()
  for (const device of devices) seen.set(named(device), (seen.get(named(device)) ?? 0) + 1)
  for (const device of devices) device.twin = (seen.get(named(device)) ?? 0) > 1
  return devices
}

/** The device a page was opened for, by any of its sign-ins. */
export const findDevice = (devices: readonly Device[], id: string | null) =>
  devices.find((device) => device.id === id || device.group?.sessions.some((session) => session.id === id)) ?? null

export type DeviceKind = { key: KindKey; name: string; devices: Device[]; signIns: number; current: boolean; risky: number }

/**
 * The devices by kind: the kind in use first, then as they were last used. In a kind this device stands first
 * and one with a risk after it, so "더 보기" never hides a warning.
 */
export function kindsOf(devices: readonly Device[]): DeviceKind[] {
  const kinds = new Map<KindKey, Device[]>()
  for (const device of devices) kinds.set(device.kind, [...(kinds.get(device.kind) ?? []), device])
  const rank = (device: Device) => (device.current ? 0 : !device.group ? 3 : device.risk ? 1 : 2)
  return [...kinds].map(([key, list]) => ({
    key,
    name: KIND_NAME[key],
    devices: list.sort((a, b) => rank(a) - rank(b)),
    signIns: list.reduce((sum, device) => sum + (device.group?.sessions.length ?? 0), 0),
    current: list.some((device) => device.current),
    risky: list.filter((device) => device.group && device.risk).length,
  }))
}

/** The first few of a long list. Never all but one: "1개 더 보기" takes as much room as the one. */
export const firstFew = <T>(items: readonly T[], few: number) => (items.length <= few + 1 ? items : items.slice(0, few))

const DAY = 24 * 60 * 60 * 1000

/** How many days a signed-in device was not used, once that is more than 30. */
export function unusedDays(device: Device, now = Date.now()): number | null {
  const days = Math.floor((now - Date.parse(device.lastAt)) / DAY)
  return device.group && !device.current && days > 30 ? days : null
}

/** What is wrong with a device, for its row; null for nearly all of them. A signed out one can do no harm. */
export function deviceWarning(device: Device, now?: number): { tone: 'danger' | 'warn'; text: string } | null {
  if (!device.group) return null
  const days = unusedDays(device, now)
  const parts = [device.risk === 'risky' ? '위험 신호가 있었어요' : device.risk ? '확인이 필요해요' : null, days ? `${days}일 동안 쓰지 않았어요` : null].filter(Boolean)
  return parts.length ? { tone: device.risk === 'risky' ? 'danger' : 'warn', text: parts.join(' · ') } : null
}

/** "메일, 위키 +3" */
export const appsText = (apps: readonly string[]) => apps.slice(0, 2).join(', ') + (apps.length > 2 ? ` +${apps.length - 2}` : '')

/** Why there is no 신뢰하기 here; null when there is one. */
export function trustBlockedReason(group: SessionGroup): string | null {
  if (group.trustable) return null
  if (group.trusted) return '이미 신뢰한 기기예요.'
  if (group.sessions[0]!.trust.level === 'unknown') return '기기 확인 기록이 없어 신뢰할 수 없어요. 다시 로그인하면 확인될 수 있어요.'
  return 'VPN이나 프록시 같은 위험 신호가 있어 신뢰할 수 없어요.'
}

/**
 * Signs every other device out. One request takes at most 100 sessions (the server's library reads no
 * more), so it asks again while some are left and stops when a round changes nothing.
 */
export async function signOutOthers(revoke: () => Promise<unknown>, remaining: () => Promise<number>, rounds = 5): Promise<number> {
  let left = Number.POSITIVE_INFINITY
  for (let round = 0; round < rounds; round++) {
    await revoke()
    const now = await remaining()
    if (now === 0 || now >= left) return now
    left = now
  }
  return left
}
