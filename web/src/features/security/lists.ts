import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch } from '@/lib/api'
import type { Network, RiskReason } from './facts'

/** The two pickable lists behind the security page: where you are signed in, and the browsers you trust. */

/** What the server knows of a device beside its sign-in: the network, why it was found risky, and since when. */
type DeviceFacts = {
  os: string
  /** The sign-in it came from, to report it by. */
  loginId: string | null
  network: Network
  riskReasons: RiskReason[]
  firstSeenAt: string
  /** The browser it was signed in from, as a value of its own; null for a sign-in from before browsers were told apart. */
  device: string | null
}

/** A signed-in session, named by id; the server never sends its token. */
export type DeviceSession = DeviceFacts & {
  id: string
  /** Names of the apps opened with this sign-in. */
  apps: string[]
  createdAt: string
  updatedAt: string | null
  expiresAt: string | null
  current: boolean
  ipAddress: string | null
  userAgent: string | null
  label: string
  location: { city: string | null; region: string | null; country: string | null } | null
  trust: {
    level: 'trusted' | 'normal' | 'review' | 'risky' | 'unknown'
    score: number
    observedAt: string | null
    trusted: boolean
    canTrust: boolean
  }
}

/** A device that signed in during the last 30 days and is signed out now: its newest sign-in. */
export type SignedOutDevice = DeviceFacts & {
  id: string
  label: string
  lastAt: string
  ipAddress: string | null
  location: DeviceSession['location']
  trust: Pick<DeviceSession['trust'], 'level' | 'score'>
}

/** End one of your own sessions by its id. */
export function endSession(id: string) {
  return apiFetch(`/api/security/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** A session that is gone already is what was asked for. */
export async function endIfThere(entry: { id: string }) {
  try {
    await endSession(entry.id)
  } catch (cause) {
    if (!(cause instanceof ApiError && cause.status === 404)) throw cause
  }
}

/**
 * Every device: signed in now, or signed out in the last 30 days. The server lists at most 1000 sessions;
 * `more` says it stopped there, and `others` counts every session but this one, the unlisted too.
 */
export const devicesQuery = queryOptions({
  queryKey: ['security', 'sessions'],
  queryFn: () => apiFetch<{ sessions: DeviceSession[]; signedOut: SignedOutDevice[]; more?: boolean; others?: number }>('/api/security/sessions/overview'),
})

export const sessionsQuery = queryOptions({ ...devicesQuery, select: (data) => data.sessions })

export type TrustedDevice = {
  id: string
  label: string
  created_at: string
  last_seen_at: string
  expires_at: string
  revoked_at: string | null
}

export const trustedDevicesQuery = queryOptions({
  queryKey: ['security', 'trusted-devices'],
  queryFn: () => apiFetch<{ devices: TrustedDevice[] }>('/api/security/trusted-devices'),
})

/**
 * What trusting a device does. The server's rules: src/security/pre-auth-network-gate.ts (who is let off the
 * extra check), src/mfa/second-factor.ts (what still wants a real one), src/security/fingerprint.ts and
 * src/security/session-geo-binding.ts (what asks again, what ends the trust).
 */
export const TRUST_NOTES = [
  '신뢰한 기기는 정해진 기간 동안 로그인이 유지되고, 비밀번호로 로그인할 때 추가 인증을 건너뛰어요.',
  '관리자 권한, 민감한 앱, 보안 설정 변경과 VPN 접속은 그래도 다시 확인해요.',
  '위험한 IP나 기기 변조가 감지되거나 위치·네트워크가 바뀌어 로그아웃되면 신뢰가 자동으로 풀려요.',
] as const
export const TRUST_NOTE = TRUST_NOTES.join(' ')

export function isActiveDevice(device: TrustedDevice): boolean {
  return !device.revoked_at && new Date(device.expires_at) > new Date()
}

/** The two lists share one set of picks, so their ids are kept apart. */
export const sessionPick = (id: string) => `session:${id}`
export const devicePick = (id: string) => `device:${id}`

export function placeOf(location: DeviceSession['location']): string {
  return location ? [location.city, location.region, location.country].filter(Boolean).join(', ') : ''
}
