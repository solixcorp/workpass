import { queryOptions } from '@tanstack/react-query'
import type { Network, Risk } from '@/features/security/facts'
import { apiFetch } from '@/lib/api'

/** What the list does not say of an activity: how a sign-in was made, the network, and the device's risk then. */
export const activityDetailQuery = (id: string) =>
  queryOptions({
    queryKey: ['me', 'activity-detail', id],
    queryFn: () => apiFetch<{ method: string | null; network: Network; risk: Risk | null }>(`/api/me/activity/${encodeURIComponent(id)}`),
  })
