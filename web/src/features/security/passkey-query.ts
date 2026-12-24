import { queryOptions, useQuery } from '@tanstack/react-query'
import { authClient } from '@/lib/auth-client'
import { loginConfigQuery } from '@/lib/fingerprint'

export type Passkey = { id: string; name?: string | null; createdAt?: string | Date | null }

export const passkeysQuery = queryOptions({
  queryKey: ['security', 'passkeys'],
  queryFn: async () => {
    const result = await authClient.passkey.listUserPasskeys()
    if (result.error) throw new Error(result.error.message ?? 'Failed to load passkeys')
    return result.data as Passkey[]
  },
})

/** The account's passkeys, once it is known that this server takes any. */
export function usePasskeys() {
  const config = useQuery(loginConfigQuery)
  const allowed = config.data?.login.passkey
  const passkeys = useQuery({ ...passkeysQuery, enabled: allowed === true })
  return {
    /** The administrator has switched them off. */
    off: allowed === false,
    loading: config.isLoading || passkeys.isLoading,
    list: passkeys.data ?? null,
    failed: Boolean(config.error || (passkeys.error && !passkeys.data)),
    fetching: config.isFetching || passkeys.isFetching,
    retry: () => (config.error ? config.refetch() : passkeys.refetch()),
  }
}
