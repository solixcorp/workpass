import { UserCogIcon } from 'lucide-react'
import { useState } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AuditView } from '@/features/audit/audit-view'
import { ADMIN_ROLE_DESCRIPTIONS, ADMIN_ROLE_LABELS, parseRoles } from '@/lib/admin-roles'
import { AdminRoleDialog, type RoleUser } from '../admin-role-dialog'
import { Nothing, Panel } from './shared'

/** The administrator roles this person holds and what each one lets them do. */
export function RolesTab({ user, canEdit }: { user: RoleUser; canEdit: boolean }) {
  const [editing, setEditing] = useState(false)
  const held = parseRoles(user.role)
  const full = held.includes('admin')
  const roles = (Object.keys(ADMIN_ROLE_DESCRIPTIONS) as Array<keyof typeof ADMIN_ROLE_DESCRIPTIONS>).filter((role) => held.includes(role))
  return (
    <Panel
      title="관리자 역할"
      description={full && canEdit ? '최고 관리자 역할은 위쪽 ⋯ 메뉴에서 해제할 수 있어요.' : '이 사용자가 맡은 관리 업무예요.'}
      action={
        canEdit && !full ? (
          <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
            <UserCogIcon data-icon="inline-start" />
            {roles.length ? '역할 바꾸기' : '역할 주기'}
          </Button>
        ) : undefined
      }
    >
      {roles.length ? (
        <dl className="divide-y border-y">
          {roles.map((role) => (
            <div key={role} className="grid gap-1 py-3 md:grid-cols-[12rem_minmax(0,1fr)] md:gap-6">
              <dt>
                <Badge variant={role === 'admin' ? 'default' : 'secondary'}>{ADMIN_ROLE_LABELS[role]}</Badge>
              </dt>
              <dd className="text-[13px] text-ink-2">{ADMIN_ROLE_DESCRIPTIONS[role]}</dd>
            </div>
          ))}
        </dl>
      ) : (
        <Nothing>관리자 역할이 없는 일반 사용자예요. 할당된 앱을 열고 자신의 보안 설정만 관리할 수 있어요.</Nothing>
      )}
      {editing ? <AdminRoleDialog user={user} onClose={() => setEditing(false)} /> : null}
    </Panel>
  )
}

export function LogsTab({ id }: { id: string }) {
  return (
    <Panel title="시스템 로그" description="이 사용자가 한 일과 이 사용자에게 일어난 일이에요. 줄을 누르면 자세한 내용이 열려요.">
      <AuditView userId={id} keyPrefix="admin-user-logs" />
    </Panel>
  )
}
