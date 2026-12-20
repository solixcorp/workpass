import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PowerIcon, PowerOffIcon, Trash2Icon, UnlinkIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { type Target, TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import type { Binding, Policy } from '@/lib/policies'
import { clearPicks, usePicked } from '@/lib/selection'

const policiesKey = ['admin', 'policies'] as const
const bindingsKey = ['admin', 'policy-bindings'] as const

/**
 * What can be done to the picked policies at once: turn them on or off, or delete them. A policy
 * that is still connected somewhere can't be deleted, so those are left out (and named) up front.
 */
export function PoliciesBulkBar({ policies, bindings }: { policies: readonly Policy[]; bindings: readonly Binding[] | undefined }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  const [doomed, setDoomed] = useState<Policy[]>([])
  const list = policies.filter((policy) => picked.has(policy.id))
  const off = list.filter((policy) => !policy.enabled)
  const on = list.filter((policy) => policy.enabled)
  // Until the connections are known, every picked policy is tried and the server says which are still connected.
  const bound = new Set(bindings?.map((binding) => binding.policyId).filter(Boolean))
  const deletable = list.filter((policy) => !bound.has(policy.id))

  const refresh = () => queryClient.invalidateQueries({ queryKey: policiesKey })
  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const turn = (enabled: boolean) => {
    const put = (policy: Policy, value: boolean) => apiFetch(`/api/admin/policies/${policy.id}`, { method: 'PUT', body: JSON.stringify({ enabled: value }) })
    bulk.mutate(() =>
      runBulk(
        enabled ? off : on,
        (policy) => put(policy, enabled),
        enabled
          ? { done: (n) => `정책 ${n}개를 켰어요.`, partial: (done, failed) => `${done}개는 켰지만 ${failed}개는 켜지 못했어요.`, failed: '정책을 켜지 못했어요.' }
          : { done: (n) => `정책 ${n}개를 껐어요.`, partial: (done, failed) => `${done}개는 껐지만 ${failed}개는 끄지 못했어요.`, failed: '정책을 끄지 못했어요.' },
        (done) => Promise.all(done.map((policy) => put(policy, !enabled))).finally(refresh),
      ),
    )
  }

  const confirmed = async () => {
    await bulk.mutateAsync(async () => {
      const result = await runBulk(doomed, (policy) => apiFetch(`/api/admin/policies/${policy.id}`, { method: 'DELETE' }), {
        done: (n) => `정책 ${n}개를 삭제했어요.`,
        partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요. 연결된 정책인지 확인해 보세요.`,
        failed: '정책을 삭제하지 못했어요. 연결된 정책이면 먼저 연결을 해제하세요.',
      })
      if (!result.failed.length) clearPicks()
    })
    setConfirming(false)
  }

  const boundCount = list.length - deletable.length

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 정책" onClear={clearPicks}>
          <BarButton
            icon={PowerIcon}
            label="켜기"
            note={off.length ? (off.length < list.length ? `꺼진 ${off.length}개만` : null) : '모두 켜져 있어요'}
            disabled={bulk.isPending || !off.length}
            onClick={() => turn(true)}
          />
          <BarButton
            icon={PowerOffIcon}
            label="끄기"
            note={on.length ? (on.length < list.length ? `켜진 ${on.length}개만` : null) : '모두 꺼져 있어요'}
            disabled={bulk.isPending || !on.length}
            onClick={() => turn(false)}
          />
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            note={deletable.length ? (boundCount ? `연결된 ${boundCount}개는 빼고 삭제해요` : null) : '모두 연결돼 있어요. 먼저 연결을 해제하세요'}
            disabled={bulk.isPending || !deletable.length}
            onClick={() => {
              setDoomed(deletable)
              setConfirming(true)
            }}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirming}
        title={`정책 ${doomed.length}개를 삭제할까요?`}
        description="되돌릴 수 없어요. 연결된 곳이 있는 정책은 삭제되지 않아요."
        details={[{ label: '대상', value: <TargetList items={doomed.map((policy) => ({ key: policy.id, label: policy.name }))} /> }]}
        confirmLabel="삭제"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}

/** What can be done to the picked connections at once: turn them on or off, or take them apart. */
export function BindingsBulkBar({ bindings, describe }: { bindings: readonly Binding[]; describe: (binding: Binding) => Target }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  const [doomed, setDoomed] = useState<Binding[]>([])
  const list = bindings.filter((binding) => picked.has(binding.id))
  const off = list.filter((binding) => !binding.enabled)
  const on = list.filter((binding) => binding.enabled)

  const refresh = () => queryClient.invalidateQueries({ queryKey: bindingsKey })
  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const turn = (enabled: boolean) => {
    const patch = (binding: Binding, value: boolean) =>
      apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'PATCH', body: JSON.stringify({ enabled: value }) })
    bulk.mutate(() =>
      runBulk(
        enabled ? off : on,
        (binding) => patch(binding, enabled),
        enabled
          ? { done: (n) => `연결 ${n}개를 켰어요.`, partial: (done, failed) => `${done}개는 켰지만 ${failed}개는 켜지 못했어요.`, failed: '연결을 켜지 못했어요.' }
          : { done: (n) => `연결 ${n}개를 껐어요.`, partial: (done, failed) => `${done}개는 껐지만 ${failed}개는 끄지 못했어요.`, failed: '연결을 끄지 못했어요.' },
        (done) => Promise.all(done.map((binding) => patch(binding, !enabled))).finally(refresh),
      ),
    )
  }

  const confirmed = async () => {
    await bulk.mutateAsync(async () => {
      const result = await runBulk(doomed, (binding) => apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'DELETE' }), {
        done: (n) => `연결 ${n}개를 해제했어요.`,
        partial: (done, failed) => `${done}개는 해제했지만 ${failed}개는 해제하지 못했어요.`,
        failed: '해제하지 못했어요.',
      })
      if (!result.failed.length) clearPicks()
    })
    setConfirming(false)
  }

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 연결" onClear={clearPicks}>
          <BarButton
            icon={PowerIcon}
            label="켜기"
            note={off.length ? (off.length < list.length ? `꺼진 ${off.length}개만` : null) : '모두 켜져 있어요'}
            disabled={bulk.isPending || !off.length}
            onClick={() => turn(true)}
          />
          <BarButton
            icon={PowerOffIcon}
            label="끄기"
            note={on.length ? (on.length < list.length ? `켜진 ${on.length}개만` : null) : '모두 꺼져 있어요'}
            disabled={bulk.isPending || !on.length}
            onClick={() => turn(false)}
          />
          <BarButton
            icon={UnlinkIcon}
            label="연결 해제"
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
        title={`연결 ${doomed.length}개를 해제할까요?`}
        description="해제한 연결의 정책은 더 이상 적용되지 않아요. 다시 쓰려면 새로 연결해야 하니, 잠시 멈추려면 끄기를 쓰세요."
        details={[{ label: '대상', value: <TargetList items={doomed.map(describe)} /> }]}
        confirmLabel="해제"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}
