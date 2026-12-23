import { Badge } from '@/components/ui/badge'
import { adminRoleNames, ADMIN_ROLE_LABELS } from '@/lib/admin-roles'

/** What someone is here: each administrator role by name, or an ordinary user. */
export function RoleBadges({ role }: { role: string | null | undefined }) {
  const names = adminRoleNames(role)
  if (!names.length) return <Badge variant="outline">사용자</Badge>
  return (
    <span className="flex flex-wrap gap-1">
      {names.map((name) => (
        <Badge key={name} variant={name === ADMIN_ROLE_LABELS.admin ? 'default' : 'secondary'}>{name}</Badge>
      ))}
    </span>
  )
}

export function StateBadge({ active, locked = false }: { active: boolean; locked?: boolean }) {
  if (locked) return <Badge variant="destructive">잠김</Badge>
  return active ? <Badge variant="secondary">활성</Badge> : <Badge variant="destructive">비활성</Badge>
}
