import { useQuery } from '@tanstack/react-query'
import { Badge } from '@/components/ui/badge'
import { adminRoleNames, ADMIN_ROLE_LABELS } from '@/lib/admin-roles'
import { apiFetch } from '@/lib/api'

/** Each administrator role by name; an ordinary user has none to show. */
export function RoleBadges({ role }: { role: string | null | undefined }) {
  const names = adminRoleNames(role)
  if (!names.length) return null
  return (
    <span className="flex flex-wrap gap-1">
      {names.map((name) => (
        <Badge key={name} variant={name === ADMIN_ROLE_LABELS.admin ? 'default' : 'secondary'}>{name}</Badge>
      ))}
    </span>
  )
}

/** Only what keeps someone out; an account in use says nothing. */
export function StateBadge({ active, locked = false }: { active: boolean; locked?: boolean }) {
  if (locked) return <Badge variant="destructive">잠김</Badge>
  return active ? null : <Badge variant="destructive">비활성</Badge>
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
