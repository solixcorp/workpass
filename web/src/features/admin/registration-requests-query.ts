import { queryOptions, useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import type { RegistrationRequest } from '@/lib/registration'
import { useAdminAccess } from '@/lib/use-admin-access'

export const REQUESTS_PATH = '/api/admin/registration/requests'

export const registrationRequestsQuery = queryOptions({
  queryKey: ['admin', 'registration-requests'],
  queryFn: async () => (await apiFetch<{ requests: RegistrationRequest[] }>(REQUESTS_PATH)).requests,
})

/** How many people wait for an account; 0 while it is not known, or for an administrator who may not see them. */
export function useWaitingRegistrations(): number {
  const { can } = useAdminAccess()
  const { data } = useQuery({ ...registrationRequestsQuery, enabled: can('GET', REQUESTS_PATH) })
  return data?.filter((request) => request.status === 'pending_approval').length ?? 0
}
