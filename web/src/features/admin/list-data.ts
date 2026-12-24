import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { userSearchFields } from './list-logic'

/**
 * The account list, newest first, searched by name or address (the server takes one field at a time).
 * For the full administrator only, as the list itself is.
 */
export async function findUsers<T>(search: string, limit: number, offset = 0): Promise<{ users: T[]; total: number }> {
  const list = async (field?: 'email' | 'name') => {
    const result = await authClient.admin.listUsers({
      query: {
        limit,
        offset,
        sortBy: 'createdAt',
        sortDirection: 'desc',
        ...(field ? { searchField: field, searchOperator: 'contains' as const, searchValue: search } : {}),
      },
    })
    if (result.error) throw new Error(result.error.message ?? 'Failed to load users')
    return result.data as unknown as { users: T[]; total: number }
  }
  if (!search) return list()
  const [first, second] = userSearchFields(search)
  const found = await list(first)
  return found.total || !second ? found : list(second)
}

export type Lockdown = { id: string; reason: string; createdAt: string; liftedAt: string | null }

/** Whether a banned account is locked down rather than deactivated (the full administrator may ask). */
export function useLockedDown(userId: string, enabled: boolean): boolean {
  const lockdowns = useQuery({
    queryKey: ['admin', 'lockdown', userId],
    queryFn: () => apiFetch<{ lockdowns: Lockdown[] }>(`/api/security/account-lockdown/user/${userId}`),
    enabled,
    staleTime: 10_000,
  })
  return enabled && Boolean(lockdowns.data?.lockdowns.some((entry) => !entry.liftedAt))
}
