import { useMutation } from '@tanstack/react-query'
import { ShieldUserIcon, Trash2Icon, UserCogIcon, UserMinusIcon, UserRoundIcon, XIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock, SelectionFooter } from '@/components/selection-bar'
import { DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel } from '@/components/ui/dropdown-menu'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { ROLE_LABELS, type Account } from '@/lib/accounts'
import { clearPicks, usePicked } from '@/lib/selection'
import type { Invitation, Member } from './accounts-admin-page'

type Role = Member['role']

/** Deletes the picked organizations, after one confirmation that names them. */
export function AccountsBulkBar({ accounts, onDone }: { accounts: readonly Account[]; onDone: () => Promise<unknown> }) {
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  /** The organizations the confirmation names, kept as asked while it closes. */
  const [targets, setTargets] = useState<Account[]>([])
  const list = accounts.filter((account) => picked.has(account.id))

  const remove = useMutation({
    mutationFn: (items: Account[]) =>
      runBulk(items, (account) => apiFetch(`/api/admin/accounts/${account.id}`, { method: 'DELETE' }), {
        done: (n) => `조직 ${n}개를 삭제했어요.`,
        partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요.`,
        failed: '조직을 삭제하지 못했어요.',
      }),
    onSuccess: (result) => {
      if (!result.failed.length) clearPicks()
    },
    onSettled: async () => {
      setConfirming(false)
      await onDone()
    },
  })

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 조직" onClear={clearPicks}>
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            disabled={remove.isPending}
            onClick={() => {
              setTargets(list)
              setConfirming(true)
            }}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirming}
        title={`조직 ${targets.length}개를 삭제할까요?`}
        description="멤버 목록, 초대, 허용 앱, 활성 조직 선택과 조직 속성이 함께 지워져요. 외부 구성원은 다른 외부 조직에서 허용한 앱만 계속 이용할 수 있어요."
        details={[
          {
            label: '대상',
            value: <TargetList items={targets.map((account) => ({ key: account.id, label: account.displayName, hint: <span className="font-mono text-xs">{account.name}</span> }))} />,
          },
        ]}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => remove.mutate(targets)}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}

type DirectoryUser = { id: string; name: string; email: string }
type PendingInvitation = Invitation & { id: string }
/** What the confirmation asks about, kept as asked while the dialog closes. */
type Job = { kind: 'drop'; items: Member[] } | { kind: 'cancel'; items: PendingInvitation[] }

/**
 * The organization dialog's bar: for picked members, change their role or let them go; for picked
 * pending invitations, cancel them. It floats at the bottom of the dialog's scroll area (the page's
 * dock would lie under the dialog), so render it as that area's last child.
 */
export function ManageBulkBar({
  accountId,
  members,
  invitations,
  people,
  refreshMembers,
  refreshInvites,
}: {
  accountId: string
  members: readonly Member[]
  invitations: readonly Invitation[]
  people: ReadonlyMap<string, DirectoryUser>
  refreshMembers: () => Promise<unknown>
  refreshInvites: () => Promise<unknown>
}) {
  const picked = usePicked()
  const [job, setJob] = useState<Job | null>(null)
  const [open, setOpen] = useState(false)
  const ask = (next: Job) => {
    setJob(next)
    setOpen(true)
  }
  const pickedMembers = members.filter((member) => picked.has(member.userId))
  const pickedInvites = invitations.filter((entry): entry is PendingInvitation => Boolean(entry.id) && entry.status === 'pending' && picked.has(entry.id!))

  const bulk = useMutation({ mutationFn: async (work: () => Promise<unknown>) => work() })

  const memberPath = (userId: string) => `/api/admin/accounts/${accountId}/members/${userId}`
  const who = (member: Member) => people.get(member.userId)

  const changeRole = (role: Role) => {
    const targets = pickedMembers.filter((member) => member.role !== role)
    bulk.mutate(() =>
      runBulk(
        targets,
        (member) => apiFetch(memberPath(member.userId), { method: 'PATCH', body: JSON.stringify({ role }) }),
        {
          done: (n) => `${n}명의 역할을 ${ROLE_LABELS[role]}로 바꿨어요.`,
          partial: (done, failed) => `${done}명은 바꿨지만 ${failed}명은 바꾸지 못했어요.`,
          failed: '역할을 바꾸지 못했어요.',
        },
        (done) => Promise.all(done.map((member) => apiFetch(memberPath(member.userId), { method: 'PATCH', body: JSON.stringify({ role: member.role }) }))).finally(refreshMembers),
      ).finally(refreshMembers),
    )
  }

  const confirmed = async () => {
    if (!job) return
    await bulk.mutateAsync(async () => {
      const result =
        job.kind === 'drop'
          ? await runBulk(
              job.items,
              (member) => apiFetch(memberPath(member.userId), { method: 'DELETE' }),
              {
                done: (n) => `${n}명을 조직에서 내보냈어요.`,
                partial: (done, failed) => `${done}명은 내보냈지만 ${failed}명은 내보내지 못했어요.`,
                failed: '멤버를 내보내지 못했어요.',
              },
              (done) =>
                Promise.all(
                  done.map((member) =>
                    apiFetch(`/api/admin/accounts/${accountId}/members`, { method: 'POST', body: JSON.stringify({ userId: member.userId, role: member.role }) }),
                  ),
                ).finally(refreshMembers),
            ).finally(refreshMembers)
          : await runBulk(job.items, (entry) => apiFetch(`/api/admin/accounts/${accountId}/invitations/by-id/${entry.id}`, { method: 'DELETE' }), {
              done: (n) => `초대 ${n}개를 취소했어요. 그 코드로는 더 이상 참여할 수 없어요.`,
              partial: (done, failed) => `${done}개는 취소했지만 ${failed}개는 취소하지 못했어요.`,
              failed: '초대를 취소하지 못했어요.',
            }).finally(refreshInvites)
      if (!result.failed.length) clearPicks()
    })
    setOpen(false)
  }

  const toAdmin = pickedMembers.filter((member) => member.role !== 'admin').length
  const toMember = pickedMembers.filter((member) => member.role !== 'member').length

  const count = pickedMembers.length || pickedInvites.length
  const bar = pickedMembers.length ? (
    <SelectionBar count={pickedMembers.length} unit="명" label="고른 멤버" onClear={clearPicks}>
      <BarButton
        icon={UserCogIcon}
        label="역할"
        name="역할 바꾸기"
        disabled={bulk.isPending}
        menu={
          <DropdownMenuContent side="top" align="start" className="w-52">
            <DropdownMenuLabel>역할 바꾸기</DropdownMenuLabel>
            <DropdownMenuItem disabled={!toAdmin} onSelect={() => changeRole('admin')}>
              <ShieldUserIcon />
              {ROLE_LABELS.admin}로 바꾸기
              <span className="ml-auto text-xs text-ink-3 tabular-nums">{toAdmin}명</span>
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!toMember} onSelect={() => changeRole('member')}>
              <UserRoundIcon />
              {ROLE_LABELS.member}로 바꾸기
              <span className="ml-auto text-xs text-ink-3 tabular-nums">{toMember}명</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        }
      />
      <BarButton icon={UserMinusIcon} label="내보내기" danger disabled={bulk.isPending} onClick={() => ask({ kind: 'drop', items: pickedMembers })} />
    </SelectionBar>
  ) : (
    <SelectionBar count={pickedInvites.length} unit="개" label="고른 초대" onClear={clearPicks}>
      <BarButton icon={XIcon} label="초대 취소" danger disabled={bulk.isPending} onClick={() => ask({ kind: 'cancel', items: pickedInvites })} />
    </SelectionBar>
  )

  return (
    <>
      <SelectionFooter count={count}>{bar}</SelectionFooter>
      {job ? (
        <ConfirmDialog
          open={open}
          title={job.kind === 'drop' ? `${job.items.length}명을 조직에서 내보낼까요?` : `초대 ${job.items.length}개를 취소할까요?`}
          description={
            job.kind === 'drop'
              ? '이 조직을 통해 얻은 앱 권한이 회수돼요. 외부 구성원은 다른 외부 조직에서 허용한 앱만 이용할 수 있어요.'
              : '취소하면 이 코드로는 참여할 수 없어요. 이미 받은 사람에게는 알려 주지 않아요.'
          }
          details={[
            job.kind === 'drop'
              ? {
                  label: '멤버',
                  value: <TargetList unit="명" items={job.items.map((member) => ({ key: member.userId, label: who(member)?.name ?? member.userId, hint: who(member)?.email }))} />,
                }
              : {
                  label: '코드',
                  value: (
                    <TargetList
                      items={job.items.map((entry) => ({
                        key: entry.id,
                        label: <span className="font-mono">{entry.tokenPrefix}</span>,
                        hint: [ROLE_LABELS[entry.role], entry.deliverTo].filter(Boolean).join(' · '),
                      }))}
                    />
                  ),
                },
          ]}
          confirmLabel={job.kind === 'drop' ? '내보내기' : '초대 취소'}
          pending={bulk.isPending}
          onConfirm={() => void confirmed()}
          onCancel={() => setOpen(false)}
        />
      ) : null}
    </>
  )
}
