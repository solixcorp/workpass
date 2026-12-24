import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch } from '@/lib/api'

/** The security page's two pickable lists: where you are signed in, and the browsers you trust. */

/** A signed-in session, named by id; the server never sends its token. */
export type DeviceSession = {
  id: string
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

/** End one of your own sessions by its id. */
export function endSession(id: string) {
  return apiFetch(`/api/security/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

/** A session that is gone already is what was asked for. (The server also answers 404 for one it has just removed.) */
export async function endIfThere(entry: { id: string }) {
  try {
    await endSession(entry.id)
  } catch (cause) {
    if (!(cause instanceof ApiError && cause.status === 404)) throw cause
  }
}

export const sessionsQuery = queryOptions({
  queryKey: ['security', 'sessions'],
  queryFn: async () => (await apiFetch<{ sessions: DeviceSession[] }>('/api/security/sessions/overview')).sessions,
})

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
export const TRUST_NOTE =
  '신뢰한 기기에서는 30일 동안 비밀번호로 로그인할 때 추가 인증을 건너뛰어요. 관리자 권한, 민감한 앱, 보안 설정 변경과 VPN 접속은 그래도 다시 확인해요. 위험한 IP나 기기 변조가 감지되거나 위치·네트워크가 바뀌어 세션이 종료되면 신뢰가 자동으로 풀려요.'

export function isActiveDevice(device: TrustedDevice): boolean {
  return !device.revoked_at && new Date(device.expires_at) > new Date()
}

/** Both lists share one set of picks (and one bar), so their ids are kept apart. */
export const sessionPick = (id: string) => `session:${id}`
export const devicePick = (id: string) => `device:${id}`

export function placeOf(location: DeviceSession['location']): string {
  return location ? [location.city, location.region, location.country].filter(Boolean).join(', ') : ''
}
