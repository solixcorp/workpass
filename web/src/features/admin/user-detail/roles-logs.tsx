import { UserCogIcon } from 'lucide-react'
import { useState } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AuditView } from '@/features/audit/audit-view'
import { ADMIN_ROLE_DESCRIPTIONS, ADMIN_ROLE_LABELS, parseRoles } from '@/lib/admin-roles'
import { AdminRoleDialog, type RoleUser } from '../admin-role-dialog'
import { Controls, Fact, Facts } from './shared'

/** The administrator roles this person holds and what each one lets them do. */
export function RolesTab({ user, canEdit }: { user: RoleUser; canEdit: boolean }) {
  const [editing, setEditing] = useState(false)
  const held = parseRoles(user.role)
  const full = held.includes('admin')
  const roles = (Object.keys(ADMIN_ROLE_DESCRIPTIONS) as Array<keyof typeof ADMIN_ROLE_DESCRIPTIONS>).filter((role) => held.includes(role))
  const none = '관리자 역할이 없는 일반 사용자예요. 할당된 앱을 열고 자신의 보안 설정만 관리할 수 있어요.'
  return (
    <section className="flex flex-col gap-4">
      <h2 className="sr-only">관리자 역할</h2>
      <Controls about={!roles.length ? none : full && canEdit ? '최고 관리자 역할은 위쪽 ⋯ 메뉴에서 해제할 수 있어요.' : '이 사용자가 맡은 관리 업무예요.'}>
        {canEdit && !full ? (
          <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
            <UserCogIcon data-icon="inline-start" />
            {roles.length ? '역할 바꾸기' : '역할 주기'}
          </Button>
        ) : null}
      </Controls>
      {roles.length ? (
        <Facts>
          {roles.map((role) => (
            <Fact key={role} label={<Badge variant={role === 'admin' ? 'default' : 'secondary'}>{ADMIN_ROLE_LABELS[role]}</Badge>}>
              {ADMIN_ROLE_DESCRIPTIONS[role]}
            </Fact>
          ))}
        </Facts>
      ) : null}
      {editing ? <AdminRoleDialog user={user} onClose={() => setEditing(false)} /> : null}
    </section>
  )
}

/** What this person did and what was done to them. */
export function LogsTab({ id }: { id: string }) {
  return (
    <section>
      <h2 className="sr-only">로그</h2>
      <AuditView userId={id} keyPrefix="admin-user-logs" />
    </section>
  )
}
