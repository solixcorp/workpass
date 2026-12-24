import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FieldError, FieldGroup } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import type { Binding, NotificationRule, Policy } from '@/lib/policies'
import { applyPolicy, bindingsKey, rulesKey } from './policy-data'
import { lockWarning, NO_TARGET, placesFor, placesOf, summary, targetProblem, targetRef, type AppRow, type Target } from './policy-logic'
import { TargetFields } from './policy-target-fields'

type Context = { bindings: readonly Binding[]; rules: readonly NotificationRule[]; apps: readonly AppRow[] }

/** Where one policy is applied: take it off a place, or put it on another. */
export function ApplyDialog({ policy, onClose, ...context }: { policy: Policy | null; onClose: () => void } & Context) {
  const [shown, setShown] = useState<{ policy: Policy; turn: number } | null>(null)
  if (policy && policy !== shown?.policy) setShown({ policy, turn: (shown?.turn ?? 0) + 1 })
  return (
    <Dialog open={policy !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        {shown ? <Body key={shown.turn} policy={policy ?? shown.policy} onClose={onClose} {...context} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function Body({ policy, onClose, bindings, rules, apps }: { policy: Policy; onClose: () => void } & Context) {
  const queryClient = useQueryClient()
  const places = placesOf(policy, bindings, { rules, apps })
  const taken = new Set(bindings.filter((binding) => binding.policyId === policy.id).map((binding) => `${binding.target}:${binding.targetRef}`))
  const open = placesFor(policy.type).filter((place) => !((place === 'login' || place === 'password_entry') && taken.has(`${place}:`)))
  const [picked, setTo] = useState<Target>(NO_TARGET)
  // With one place to choose from, or nowhere chosen yet, the first one is offered.
  const to: Target = picked.target !== 'none' && open.includes(picked.target) ? picked : { ...picked, target: open[0] ?? 'none' }
  const [any, setAny] = useState(true)
  const [failure, setFailure] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const warning = policy.enabled && to.target !== 'none' ? lockWarning(policy.type, [to.target]) : null
  const refresh = () => Promise.all([bindingsKey, rulesKey].map((queryKey) => queryClient.invalidateQueries({ queryKey })))

  const apply = useMutation({
    mutationFn: () => applyPolicy(policy.id, to, bindings, rules, any),
    onSuccess: () => {
      toast.success(to.target === 'notification_rule' ? '이 일이 생기면 알려요.' : '정책을 적용했어요.')
      onClose()
    },
    onError: (cause: unknown) => {
      setAsking(false)
      setFailure(koreanText(cause, '적용하지 못했어요. 고른 곳을 확인해 주세요.'))
    },
    onSettled: refresh,
  })

  const remove = useMutation({
    mutationFn: (binding: Binding) => apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'DELETE' }),
    onSuccess: (_, binding) => {
      toast.success('적용을 해제했어요.', {
        action: {
          label: '되돌리기',
          onClick: () => {
            const { target, targetRef: ref, policyId, orderIndex, mode, negate, failureResult, enabled } = binding
            void apiFetch('/api/admin/policy-bindings', { method: 'POST', body: JSON.stringify({ target, targetRef: ref, policyId, order: orderIndex, mode, negate, failureResult, enabled }) })
              .catch((cause: unknown) => toast.error(koreanText(cause, '되돌리지 못했어요.')))
              .finally(() => void refresh())
          },
        },
      })
    },
    onError: (cause: unknown) => toast.error(koreanText(cause, '해제하지 못했어요.')),
    onSettled: refresh,
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const wrong = to.target === 'application' && !targetRef(to) ? '앱을 골라 주세요.' : targetProblem(to)
    setFailure(wrong)
    if (wrong) return
    if (warning) setAsking(true)
    else apply.mutate()
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{policy.name} 적용할 곳</DialogTitle>
        <DialogDescription>{summary(policy)}</DialogDescription>
      </DialogHeader>
      {places.length ? (
        <ul aria-label="지금 적용한 곳" className="flex flex-col divide-y rounded-lg border">
          {places.map((place) => (
            <li key={place.id} className="flex items-center gap-3 py-1.5 pr-1.5 pl-3.5">
              <span className="flex min-w-0 flex-1 flex-col text-sm wrap-anywhere">
                {place.text}
                {place.off ? <span className="text-[13px] text-ink-3">꺼 둠</span> : null}
                {place.problem ? <span className="text-[13px] text-danger-text">{place.problem}</span> : null}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="max-md:min-h-10"
                aria-label={`${place.text} 해제`}
                disabled={remove.isPending}
                onClick={() => remove.mutate(bindings.find((binding) => binding.id === place.id)!)}
              >
                해제
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[13px] text-ink-2">아직 어디에도 적용하지 않았어요.</p>
      )}
      {open.length ? (
        <form id="policy-apply" onSubmit={submit} noValidate>
          <FieldGroup>
            <TargetFields
              type={policy.type}
              value={to}
              onChange={(next) => {
                setTo(next)
                setFailure(null)
              }}
              apps={apps}
              rules={rules}
              bindings={bindings}
              taken={taken}
              later={false}
              any={any}
              onAny={setAny}
            />
            <div aria-live="polite">{failure ? <FieldError>{failure}</FieldError> : null}</div>
          </FieldGroup>
        </form>
      ) : null}
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={apply.isPending}>
          닫기
        </Button>
        {open.length ? (
          <Button type="submit" form="policy-apply" disabled={apply.isPending}>
            {apply.isPending ? <Spinner data-icon="inline-start" /> : null}
            적용
          </Button>
        ) : null}
      </DialogFooter>
      <ConfirmDialog
        open={asking}
        title="이 정책을 적용할까요?"
        description={warning ?? ''}
        confirmLabel="적용"
        pending={apply.isPending}
        onConfirm={() => apply.mutate()}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}
