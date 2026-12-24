import type { DeviceSession } from './lists'

/** How the security page's list of signed-in places is ordered, grouped and worded. */

export type SessionGroup = {
  /** Stays the same while the same browser and place are signed in, so picks survive a refetch. */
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

/** "Goyang-si, 대한민국": the city and the country, without the region between them. */
export function shortPlace(location: DeviceSession['location']): string {
  if (!location) return ''
  return [location.city ?? location.region, location.country && countryName(location.country)].filter(Boolean).join(', ')
}

export const riskOf = (session: DeviceSession) => (session.trust.level === 'risky' || session.trust.level === 'review' ? session.trust.level : null)

export const RISK_TEXT = {
  review: '확인이 필요한 로그인이었어요.',
  risky: '위험 신호가 있었어요. 본인이 아니라면 로그아웃하세요.',
} as const

/**
 * This device first, on its own; then the other sign-ins by last activity. Sign-ins of the same browser
 * from the same place are one row, unless one has a warning or a trust the others do not.
 */
export function groupSessions(sessions: readonly DeviceSession[]): SessionGroup[] {
  const groups = new Map<string, SessionGroup>()
  const sorted = [...sessions].sort((a, b) => Number(b.current) - Number(a.current) || Date.parse(activeAt(b)) - Date.parse(activeAt(a)))
  for (const session of sorted) {
    const place = shortPlace(session.location) || session.ipAddress || ''
    const key = session.current ? `current:${session.id}` : [session.label, place, riskOf(session) ?? '', session.trust.trusted ? 'trusted' : ''].join('|')
    const group = groups.get(key)
    if (group) {
      group.sessions.push(session)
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
