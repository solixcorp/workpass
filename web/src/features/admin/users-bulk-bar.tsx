import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Building2Icon, LogOutIcon, UserCheckIcon, UsersRoundIcon, UserXIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import type { Account } from '@/lib/accounts'
import { clearPicks, usePicked } from '@/lib/selection'
import type { ManagedUser } from './user-actions'

type Group = { id: string; name: string; description: string }
type Confirm = 'ban' | 'sessions' | null

async function ok(result: { error?: { message?: string } | null }) {
  if (result.error) throw new Error(result.error.message ?? 'failed')
}

/**
 * What can be done to the picked users at once: put them in a group or an organization, end their
 * sessions, deactivate them or bring them back. Your own account is left out of what would lock you out.
 */
export function UsersBulkBar({ users, currentUserId }: { users: readonly ManagedUser[]; currentUserId: string | undefined }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirm, setConfirm] = useState<Confirm>(null)
  const list = users.filter((user) => picked.has(user.id))
  const others = list.filter((user) => user.id !== currentUserId)
  const active = others.filter((user) => !user.banned)
  const banned = list.filter((user) => user.banned)
  const selfPicked = list.length !== others.length

  const groups = useQuery({
    queryKey: ['admin', 'groups'],
    queryFn: () => apiFetch<{ groups: Group[] }>('/api/admin/directory-groups?limit=100'),
    enabled: list.length > 0,
    staleTime: 30_000,
  })
  const accounts = useQuery({
    queryKey: ['admin', 'accounts'],
    queryFn: () => apiFetch<{ accounts: Account[] }>('/api/admin/accounts?limit=100'),
    enabled: list.length > 0,
    staleTime: 30_000,
  })

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin'] })

  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const addToGroup = (group: Group) =>
    bulk.mutate(() =>
      runBulk(list, (user) => apiFetch(`/api/admin/directory-groups/${group.id}/members`, { method: 'POST', body: JSON.stringify({ userId: user.id }) }), {
        done: (n) => `${n}명을 ${group.name} 그룹에 넣었어요.`,
        partial: (done, failed) => `${done}명은 넣었지만 ${failed}명은 넣지 못했어요. 이미 멤버인지 확인해 보세요.`,
        failed: '그룹에 넣지 못했어요.',
      }, (done) => Promise.all(done.map((user) => apiFetch(`/api/admin/directory-groups/${group.id}/members/${user.id}`, { method: 'DELETE' }))).finally(refresh)),
    )

  const addToAccount = (account: Account) =>
    bulk.mutate(() =>
      runBulk(list, (user) => apiFetch(`/api/admin/accounts/${account.id}/members`, { method: 'POST', body: JSON.stringify({ userId: user.id, role: 'member' }) }), {
        done: (n) => `${n}명을 ${account.displayName}에 넣었어요.`,
        partial: (done, failed) => `${done}명은 넣었지만 ${failed}명은 넣지 못했어요. 이미 소속인지 확인해 보세요.`,
        failed: '조직에 넣지 못했어요.',
      }, (done) => Promise.all(done.map((user) => apiFetch(`/api/admin/accounts/${account.id}/members/${user.id}`, { method: 'DELETE' }))).finally(refresh)),
    )

  const unban = () =>
    bulk.mutate(() =>
      runBulk(banned, async (user) => ok(await authClient.admin.unbanUser({ userId: user.id })), {
        done: (n) => `${n}명을 다시 활성화했어요.`,
        failed: '다시 활성화하지 못했어요.',
      }, (done) => Promise.all(done.map(async (user) => ok(await authClient.admin.banUser({ userId: user.id })))).finally(refresh)),
    )

  const confirmed = async () => {
    const kind = confirm
    if (!kind) return
    await bulk.mutateAsync(async () => {
      const result =
        kind === 'ban'
          ? await runBulk(active, async (user) => ok(await authClient.admin.banUser({ userId: user.id })), {
              done: (n) => `${n}명을 비활성화했어요.`,
              failed: '비활성화하지 못했어요.',
            }, (done) => Promise.all(done.map(async (user) => ok(await authClient.admin.unbanUser({ userId: user.id })))).finally(refresh))
          : await runBulk(others, async (user) => ok(await authClient.admin.revokeUserSessions({ userId: user.id })), {
              done: (n) => `${n}명의 세션을 모두 끝냈어요.`,
              failed: '세션을 끝내지 못했어요.',
            })
      if (!result.failed.length) clearPicks()
    })
    setConfirm(null)
  }

  const selfNote = selfPicked ? '내 계정은 빼고 처리해요' : null
  const internal = (accounts.data?.accounts ?? []).filter((account) => account.kind === 'internal')
  const external = (accounts.data?.accounts ?? []).filter((account) => account.kind === 'external')

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="명" label="고른 사용자" full onClear={clearPicks}>
          <BarButton
            icon={UsersRoundIcon}
            label="그룹"
            name="그룹에 넣기"
            disabled={bulk.isPending}
            menu={
              <DropdownMenuContent side="top" align="start" className="w-60">
                <DropdownMenuLabel>그룹에 넣기</DropdownMenuLabel>
                {groups.data?.groups.length ? (
                  groups.data.groups.map((group) => (
                    <DropdownMenuItem key={group.id} onSelect={() => addToGroup(group)}>
                      <UsersRoundIcon />
                      <span className="flex min-w-0 flex-col">
                        <span className="truncate">{group.name}</span>
                        {group.description ? <span className="truncate text-xs text-ink-3">{group.description}</span> : null}
                      </span>
                    </DropdownMenuItem>
                  ))
                ) : (
                  <DropdownMenuItem disabled>{groups.isPending ? '불러오는 중이에요' : '그룹이 없어요'}</DropdownMenuItem>
                )}
              </DropdownMenuContent>
            }
          />
          <BarButton
            icon={Building2Icon}
            label="조직"
            name="조직에 넣기"
            disabled={bulk.isPending}
            menu={
              <DropdownMenuContent side="top" align="start" className="w-60">
                <DropdownMenuLabel>조직에 넣기</DropdownMenuLabel>
                {internal.map((account) => (
                  <DropdownMenuItem key={account.id} onSelect={() => addToAccount(account)}>
                    <Building2Icon />
                    <span className="truncate">{account.displayName}</span>
                  </DropdownMenuItem>
                ))}
                {internal.length && external.length ? <DropdownMenuSeparator /> : null}
                {external.length ? <DropdownMenuLabel>외부 조직</DropdownMenuLabel> : null}
                {external.map((account) => (
                  <DropdownMenuItem key={account.id} onSelect={() => addToAccount(account)}>
                    <Building2Icon />
                    <span className="truncate">{account.displayName}</span>
                  </DropdownMenuItem>
                ))}
                {!internal.length && !external.length ? (
                  <DropdownMenuItem disabled>{accounts.isPending ? '불러오는 중이에요' : '조직이 없어요'}</DropdownMenuItem>
                ) : null}
              </DropdownMenuContent>
            }
          />
          <BarButton
            icon={LogOutIcon}
            label="세션 종료"
            name="모든 세션 종료"
            note={others.length ? selfNote : '내 계정만 골랐어요'}
            disabled={bulk.isPending || !others.length}
            onClick={() => setConfirm('sessions')}
          />
          {banned.length ? (
            <BarButton
              icon={UserCheckIcon}
              label="다시 활성화"
              note={banned.length < list.length ? `비활성인 ${banned.length}명만` : null}
              disabled={bulk.isPending}
              onClick={unban}
            />
          ) : null}
          <BarButton
            icon={UserXIcon}
            label="비활성화"
            hotkey={DELETE_KEY}
            danger
            note={active.length ? (active.length < list.length ? `활성인 ${active.length}명만${selfPicked ? ', 내 계정은 빼고' : ''}` : selfNote) : '비활성화할 사용자가 없어요'}
            disabled={bulk.isPending || !active.length}
            onClick={() => setConfirm('ban')}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirm !== null}
        title={confirm === 'ban' ? `${active.length}명을 비활성화할까요?` : `${others.length}명의 세션을 모두 끝낼까요?`}
        description={
          confirm === 'ban'
            ? '로그인할 수 없게 되고, 열려 있는 세션도 끝나요. 나중에 다시 활성화할 수 있어요.'
            : '이 사용자들이 로그인해 둔 모든 기기에서 로그아웃돼요. 계정 자체는 그대로예요.'
        }
        details={[{ label: '대상', value: <TargetList unit="명" items={(confirm === 'ban' ? active : others).map((user) => ({ key: user.id, label: user.name, hint: user.email }))} /> }]}
        confirmLabel={confirm === 'ban' ? '비활성화' : '세션 종료'}
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirm(null)}
      />
    </>
  )
}
