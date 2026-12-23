import { useQuery } from '@tanstack/react-query'
import { canCallAdminApi, canChangeUser, isSuperAdmin } from '@/lib/admin-roles'
import { sessionQuery } from '@/lib/queries'

/**
 * What the signed-in administrator may do. Screens leave out the controls (and the queries) the server would refuse:
 * `can('PATCH', `/api/admin/applications/${slug}`)`.
 */
export function useAdminAccess() {
  const { data: session } = useQuery(sessionQuery)
  return {
    superAdmin: isSuperAdmin(session),
    can: (method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string) => canCallAdminApi(session, method, path),
    /** With `can`, for anything done to one user's account. */
    canChange: (target: { role?: string | null }) => canChangeUser(session, target),
  }
}
