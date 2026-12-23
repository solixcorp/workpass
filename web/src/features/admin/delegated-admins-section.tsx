import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ADMIN_ROLE_DESCRIPTIONS, ADMIN_ROLE_LABELS, adminRoleNames, parseRoles } from '@/lib/admin-roles'
import { apiFetch } from '@/lib/api'
import { AdminRoleDialog, type RoleUser } from './admin-role-dialog'
import { adminRolesKey, serverText } from './people-data'
import { RoleBadges } from './user-badges'
import { Panel } from './user-detail/shared'

/** Who administers WorkPass and what each role may do. For the full administrator only, as on the server. */
export function DelegatedAdminsSection({ assignOpen, onAssignOpenChange }: { assignOpen: boolean; onAssignOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<RoleUser | null>(null)
  const [removing, setRemoving] = useState<RoleUser | null>(null)
  const admins = useQuery({
    queryKey: adminRolesKey,
    queryFn: () => apiFetch<{ users: RoleUser[] }>('/api/admin/admin-roles'),
  })

  const remove = useMutation({
    mutationFn: (user: RoleUser) => apiFetch(`/api/admin/admin-roles/${encodeURIComponent(user.id)}`, { method: 'DELETE' }),
    onSuccess: async (_, user) => {
      toast.success(`${user.name || user.email}의 관리자 역할을 해제했어요.`)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: adminRolesKey }),
        queryClient.invalidateQueries({ queryKey: ['admin', 'users'] }),
      ])
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '관리자 역할을 해제하지 못했어요.')),
    onSettled: () => setRemoving(null),
  })

  const full = (user: RoleUser) => parseRoles(user.role).includes('admin')
  // The full administrators first; the server sorts by name.
  const list = [...(admins.data?.users ?? [])].sort((a, b) => Number(full(b)) - Number(full(a)))

  return (
    <div className="flex flex-col gap-8">
      <Panel title="관리자" description="최고 관리자를 지정하거나 해제하려면 그 사용자의 화면에서 ⋯ 메뉴를 쓰세요.">
        {admins.error ? (
          <Alert variant="destructive">
            <AlertDescription>{serverText(admins.error, '관리자 목록을 불러오지 못했어요.')}</AlertDescription>
          </Alert>
        ) : admins.isPending ? (
          <div className="flex flex-col gap-2">
            {Array.from({ length: 3 }, (_, index) => (
              <Skeleton key={index} className="h-12 rounded-md" />
            ))}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>사용자</TableHead>
                <TableHead>역할</TableHead>
                <TableHead className="w-44" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((user) => (
                <TableRow key={user.id}>
                  <TableCell>
                    <div className="flex min-w-0 flex-col">
                      <Link to="/admin/users/$id" params={{ id: user.id }} className="truncate font-medium text-ink underline-offset-4 hover:underline">
                        {user.name || user.email}
                      </Link>
                      <span className="truncate text-xs text-ink-3">{user.email}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <RoleBadges role={user.role} />
                  </TableCell>
                  <TableCell>
                    {full(user) ? null : (
                      <div className="flex items-center justify-end gap-1">
                        <Button variant="outline" size="sm" aria-label={`${user.email} 역할 바꾸기`} onClick={() => setEditing(user)}>
                          역할 바꾸기
                        </Button>
                        <Button variant="destructive-ghost" size="sm" aria-label={`${user.email} 역할 해제`} onClick={() => setRemoving(user)}>
                          해제
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>

      <Panel title="역할마다 할 수 있는 일" description="한 사람이 여러 역할을 함께 맡을 수 있어요.">
        <dl className="divide-y border-y">
          {(Object.keys(ADMIN_ROLE_DESCRIPTIONS) as Array<keyof typeof ADMIN_ROLE_DESCRIPTIONS>).map((role) => (
            <div key={role} className="grid gap-1 py-3 md:grid-cols-[12rem_minmax(0,1fr)] md:gap-6">
              <dt className="text-sm font-medium text-ink">{ADMIN_ROLE_LABELS[role]}</dt>
              <dd className="text-[13px] text-ink-2">{ADMIN_ROLE_DESCRIPTIONS[role]}</dd>
            </div>
          ))}
        </dl>
      </Panel>

      {assignOpen ? <AdminRoleDialog onClose={() => onAssignOpenChange(false)} /> : null}
      {editing ? <AdminRoleDialog key={editing.id} user={editing} onClose={() => setEditing(null)} /> : null}
      <ConfirmDialog
        open={removing !== null}
        title="관리자 역할을 해제할까요?"
        description="더는 관리 화면을 열 수 없고, 모든 기기에서 바로 로그아웃돼요. 계정과 앱 접근은 그대로예요."
        details={removing ? [{ label: '사용자', value: `${removing.name} · ${removing.email}` }, { label: '역할', value: adminRoleNames(removing.role).join(', ') }] : []}
        confirmLabel="역할 해제"
        pending={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing)}
        onCancel={() => setRemoving(null)}
      />
    </div>
  )
}
