import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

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

export function isActiveDevice(device: TrustedDevice): boolean {
  return !device.revoked_at && new Date(device.expires_at) > new Date()
}

/** Both lists share one set of picks (and one bar), so their ids are kept apart. */
export const sessionPick = (id: string) => `session:${id}`
export const devicePick = (id: string) => `device:${id}`

export function placeOf(location: DeviceSession['location']): string {
  return location ? [location.city, location.region, location.country].filter(Boolean).join(', ') : ''
}
