import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

export type Connected = { clientId: string; slug: string | null; applicationName: string; activeTokens: number; lastIssuedAt: string | null; consentGrantedAt: string | null; scopes: string[] }

/** This portal itself is how the person got here, not an app they let in. */
const PORTAL = 'workpass-dashboard'

export function useConnectedApps() {
  const query = useQuery({ queryKey: ['me', 'connected-apps'], queryFn: () => apiFetch<{ apps: Connected[] }>('/api/me/connected-apps') })
  const apps = (query.data?.apps ?? []).filter((app) => app.slug !== PORTAL).sort((a, b) => (b.lastIssuedAt ?? '').localeCompare(a.lastIssuedAt ?? ''))
  return { ...query, apps }
}
