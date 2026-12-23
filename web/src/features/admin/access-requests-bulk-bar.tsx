import { useMutation } from '@tanstack/react-query'
import { ShieldOffIcon, Trash2Icon, UnlinkIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { clearPicks, usePicked } from '@/lib/selection'
import { removeBinding, removeRule, type Binding, type Rule } from './governance-data'
import type { AdminRequest } from './access-requests-page'

/** What the confirmation asks about, kept as it was asked while the dialog closes. */
type Job =
  | { kind: 'rules'; items: Rule[]; kept: number }
  | { kind: 'bindings'; items: Binding[] }
  | { kind: 'requests'; items: AdminRequest[] }

/**
 * The page's one bar, for whichever list holds the picks: delete rules (a rule an app is still bound
 * to is left alone, as the server refuses it), unbind apps, or revoke approved requests.
 */
export function AccessRequestsBulkBar({
  rules = [],
  bindings = [],
  requests = [],
  appName,
  personName = () => '',
  refresh,
}: {
  rules?: readonly Rule[]
  bindings?: readonly Binding[]
  /** The approved requests: the ones that can be revoked. */
  requests?: readonly AdminRequest[]
  appName: (subject: string) => string
  personName?: (userId: string) => string
  refresh: { rules?: () => Promise<unknown>; bindings?: () => Promise<unknown>; requests?: () => Promise<unknown> }
}) {
  const picked = usePicked()
  const [job, setJob] = useState<Job | null>(null)
  const [open, setOpen] = useState(false)
  const ask = (next: Job) => {
    setJob(next)
    setOpen(true)
  }

  const pickedRules = rules.filter((rule) => picked.has(rule.id))
  const pickedBindings = bindings.filter((binding) => picked.has(binding.id))
  const pickedRequests = requests.filter((request) => picked.has(request.id))

  const bound = new Set(bindings.map((binding) => binding.ruleId))
  const deletable = pickedRules.filter((rule) => !bound.has(rule.id))
  const ruleName = (id: string) => rules.find((rule) => rule.id === id)?.name ?? '—'

  const bulk = useMutation({ mutationFn: async (work: () => Promise<{ failed: unknown[] }>) => work() })

  const confirmed = async () => {
    if (!job) return
    await bulk.mutateAsync(async () => {
      const result =
        job.kind === 'rules'
          ? await runBulk(job.items, (rule) => removeRule(rule.id), {
              done: (n) => `규칙 ${n}개를 삭제했어요.`,
              partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요. 앱에 연결된 규칙은 삭제할 수 없어요.`,
              failed: '규칙을 삭제하지 못했어요. 앱에 연결된 규칙은 삭제할 수 없어요.',
            }).finally(refresh.rules)
          : job.kind === 'bindings'
            ? await runBulk(job.items, (binding) => removeBinding(binding.id), {
                done: (n) => `앱 연결 ${n}개를 해제했어요.`,
                partial: (done, failed) => `${done}개는 해제했지만 ${failed}개는 해제하지 못했어요.`,
                failed: '해제하지 못했어요.',
              }).finally(refresh.bindings)
            : await runBulk(job.items, (request) => apiFetch(`/api/admin/access-requests/${request.id}/revoke`, { method: 'POST', body: '{}' }), {
                done: (n) => `${n}건의 접근을 회수했어요.`,
                partial: (done, failed) => `${done}건은 회수했지만 ${failed}건은 회수하지 못했어요.`,
                failed: '회수하지 못했어요.',
              }).finally(refresh.requests)
      if (!result.failed.length) clearPicks()
      return result
    })
    setOpen(false)
  }

  let bar = null
  let count = 0
  if (pickedRules.length) {
    count = pickedRules.length
    const kept = pickedRules.length - deletable.length
    bar = (
      <SelectionBar count={count} unit="개" label="고른 규칙" onClear={clearPicks}>
        <BarButton
          icon={Trash2Icon}
          label="삭제"
          hotkey={DELETE_KEY}
          danger
          note={!deletable.length ? '앱에 연결된 규칙은 삭제할 수 없어요' : kept ? `앱에 연결되지 않은 ${deletable.length}개만` : null}
          disabled={bulk.isPending || !deletable.length}
          onClick={() => ask({ kind: 'rules', items: deletable, kept })}
        />
      </SelectionBar>
    )
  } else if (pickedBindings.length) {
    count = pickedBindings.length
    bar = (
      <SelectionBar count={count} unit="개" label="고른 앱 연결" onClear={clearPicks}>
        <BarButton icon={UnlinkIcon} label="연결 해제" hotkey={DELETE_KEY} danger disabled={bulk.isPending} onClick={() => ask({ kind: 'bindings', items: pickedBindings })} />
      </SelectionBar>
    )
  } else if (pickedRequests.length) {
    count = pickedRequests.length
    bar = (
      <SelectionBar count={count} unit="건" label="고른 요청" onClear={clearPicks}>
        <BarButton icon={ShieldOffIcon} label="회수" name="접근 회수" hotkey={DELETE_KEY} danger disabled={bulk.isPending} onClick={() => ask({ kind: 'requests', items: pickedRequests })} />
      </SelectionBar>
    )
  }

  const dialog = job ? describe(job, { ruleName, appName, personName }) : null

  return (
    <>
      <SelectionDock count={count}>{bar}</SelectionDock>
      {dialog ? (
        <ConfirmDialog
          open={open}
          title={dialog.title}
          description={dialog.description}
          details={dialog.details}
          confirmLabel={dialog.confirmLabel}
          pending={bulk.isPending}
          onConfirm={() => void confirmed()}
          onCancel={() => setOpen(false)}
        />
      ) : null}
    </>
  )
}

/** The confirmation's words and targets for one job. */
function describe(job: Job, { ruleName, appName, personName }: Record<'ruleName' | 'appName' | 'personName', (id: string) => string>) {
  switch (job.kind) {
    case 'rules':
      return {
        title: `규칙 ${job.items.length}개를 삭제할까요?`,
        description: job.kept ? `삭제한 규칙은 되돌릴 수 없어요. 앱에 연결된 ${job.kept}개는 그대로 남겨 둬요.` : '삭제한 규칙은 되돌릴 수 없어요.',
        details: [{ label: '규칙', value: <TargetList items={job.items.map((rule) => ({ key: rule.id, label: rule.name }))} /> }],
        confirmLabel: '삭제',
      }
    case 'bindings':
      return {
        title: `앱 연결 ${job.items.length}개를 해제할까요?`,
        description: '이 앱들이 받은 요청 기록이 모두 지워지고, 승인받아 쓰던 사람도 바로 앱을 열 수 없게 돼요. 되돌릴 수 없어요.',
        details: [
          {
            label: '앱',
            value: (
              <TargetList
                items={job.items.map((binding) => ({ key: binding.id, label: appName(binding.subject), hint: ruleName(binding.ruleId) }))}
              />
            ),
          },
        ],
        confirmLabel: '해제',
      }
    case 'requests':
      return {
        title: `승인한 접근 ${job.items.length}건을 회수할까요?`,
        description: '이 사용자들은 바로 앱을 열 수 없게 돼요. 이미 앱에서 열어 둔 세션은 앱이 확인할 때까지 남을 수 있어요.',
        details: [
          {
            label: '요청',
            value: (
              <TargetList
                unit="건"
                items={job.items.map((request) => ({ key: request.id, label: personName(request.userId), hint: appName(request.subject) }))}
              />
            ),
          },
        ],
        confirmLabel: '회수',
      }
  }
}
