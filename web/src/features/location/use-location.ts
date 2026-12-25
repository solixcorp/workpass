import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { DEFAULTS } from './rules'
import type { LocationView, Place, Policy } from './types'

export const locationQuery = queryOptions({
  queryKey: ['admin', 'location'],
  queryFn: () => apiFetch<LocationView>('/api/admin/location'),
})

export function useRefreshLocation() {
  const queryClient = useQueryClient()
  return () => {
    // The sidebar names the place this browser is at.
    void queryClient.invalidateQueries({ queryKey: ['me', 'place'] })
    return queryClient.invalidateQueries({ queryKey: locationQuery.queryKey })
  }
}

/** Changes to the policy. The server takes the whole of it, so a change is laid over the newest one known here. */
export function useSavePolicy() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: async (patch: Partial<Policy>) => {
      const { policy } = queryClient.getQueryData(locationQuery.queryKey)!
      const next: Policy = { ...policy, corroborationKm: policy.corroborationKm ?? DEFAULTS.corroborationKm, ...patch }
      await apiFetch('/api/admin/location/policy', { method: 'PUT', body: JSON.stringify(next) })
      return next
    },
    // One at a time: two at once would each carry the other's old value.
    scope: { id: 'location-policy' },
    onSuccess: async (policy) => {
      queryClient.setQueryData(locationQuery.queryKey, (view) => view && { ...view, policy })
      // `self` is judged by the server, so the rest is asked again.
      await queryClient.invalidateQueries({ queryKey: locationQuery.queryKey })
    },
  })
}

export const savePlace = ({ id, ...body }: Place) => apiFetch(`/api/admin/location/places/${id}`, { method: 'PUT', body: JSON.stringify(body) })
