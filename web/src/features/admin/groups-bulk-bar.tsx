import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Trash2Icon, UserMinusIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock, SelectionFooter } from '@/components/selection-bar'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { clearPicks, usePicked } from '@/lib/selection'

type BulkGroup = { id: string; name: string; description: string }
export type BulkMember = { userId: string; name: string | null; email: string | null }

/** Deletes the picked groups, after one confirmation that names them. */
export function GroupsBulkBar({ groups }: { groups: readonly BulkGroup[] }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  // What the confirmation names, kept as it was asked so the dialog doesn't change while it closes.
  const [doomed, setDoomed] = useState<BulkGroup[]>([])
  const list = groups.filter((group) => picked.has(group.id))

  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'groups'] }),
  })

  const confirmed = async () => {
    await bulk.mutateAsync(async () => {
      const result = await runBulk(doomed, (group) => apiFetch(`/api/admin/directory-groups/${group.id}`, { method: 'DELETE' }), {
        done: (n) => `그룹 ${n}개를 삭제했어요.`,
        partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요.`,
        failed: '그룹을 삭제하지 못했어요.',
      })
      if (!result.failed.length) clearPicks()
    })
    setConfirming(false)
  }

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 그룹" onClear={clearPicks}>
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            disabled={bulk.isPending}
            onClick={() => {
              setDoomed(list)
              setConfirming(true)
            }}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirming}
        title={`그룹 ${doomed.length}개를 삭제할까요?`}
        description="각 그룹의 멤버 목록과 그룹 속성이 함께 지워져요. 이 그룹들을 조건으로 쓰는 앱 접근 정책은 그룹이 없어진 상태로 남아요."
        details={[{ label: '대상', value: <TargetList items={doomed.map((group) => ({ key: group.id, label: group.name, hint: group.description }))} unit="개" /> }]}
        confirmLabel="삭제"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}

/**
 * The bar inside a group's member dialog: takes the picked members out of the group. Render it as
 * right before the dialog's footer: it floats at the foot of the scroll area instead of the page's
 * dock, and listens for the Delete key itself (the page's keys stand aside while a dialog is open).
 */
export function MembersBulkBar({ groupId, groupName, members }: { groupId: string; groupName: string; members: readonly BulkMember[] }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  const [leaving, setLeaving] = useState<BulkMember[]>([])
  const list = members.filter((member) => picked.has(member.userId))

  const refresh = () => Promise.all([['admin', 'group', groupId], ['admin', 'groups']].map((queryKey) => queryClient.invalidateQueries({ queryKey })))
  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const ask = () => {
    setLeaving(list)
    setConfirming(true)
  }

  const askRef = useRef(ask)
  useEffect(() => {
    askRef.current = ask
  })
  const ready = list.length > 0 && !bulk.isPending
  useEffect(() => {
    if (!ready) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== DELETE_KEY.key || event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented) return
      const target = event.target instanceof Element ? event.target : null
      if (!target?.closest('[data-slot="dialog-content"]') || target.closest('input, textarea, select, [contenteditable="true"]')) return
      if (document.querySelector('[role="alertdialog"][data-state="open"], [role="menu"]')) return
      event.preventDefault()
      askRef.current()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [ready])

  const confirmed = async () => {
    await bulk.mutateAsync(() =>
      runBulk(
        leaving,
        (member) => apiFetch(`/api/admin/directory-groups/${groupId}/members/${member.userId}`, { method: 'DELETE' }),
        {
          done: (n) => `${n}명을 ${groupName} 그룹에서 뺐어요.`,
          partial: (done, failed) => `${done}명은 뺐지만 ${failed}명은 빼지 못했어요.`,
          failed: '멤버를 내보내지 못했어요.',
        },
        (done) =>
          Promise.all(
            done.map((member) => apiFetch(`/api/admin/directory-groups/${groupId}/members`, { method: 'POST', body: JSON.stringify({ userId: member.userId }) })),
          ).finally(refresh),
      ),
    )
    setConfirming(false)
  }

  return (
    <>
      <SelectionFooter count={list.length}>
        <SelectionBar count={list.length} unit="명" label="고른 멤버" onClear={clearPicks}>
          <BarButton icon={UserMinusIcon} label="멤버에서 빼기" hotkey={DELETE_KEY} danger disabled={bulk.isPending} onClick={ask} />
        </SelectionBar>
      </SelectionFooter>
      <ConfirmDialog
        open={confirming}
        title={`${leaving.length}명을 그룹에서 뺄까요?`}
        description="이 그룹으로 받던 앱 접근과 권한이 바로 사라져요."
        details={[
          {
            label: '대상',
            value: <TargetList items={leaving.map((member) => ({ key: member.userId, label: member.name ?? member.userId, hint: member.email }))} unit="명" />,
          },
        ]}
        confirmLabel="빼기"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}
