import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { PickCheckbox, type Target as PickTarget, usePickRow, usePrunePicks } from '@/components/pick'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { ROW_BUTTON, RowMenu, Rows } from '@/features/security/row'
import { ApiError, apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import type { Binding, NotificationRule, Policy } from '@/lib/policies'
import { getPicked, useSelectAll, visibleRowIds } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { appRowsQuery } from './governance-data'
import { NotificationRules } from './notification-rules'
import { BindingsBulkBar, PoliciesBulkBar } from './policies-bulk-bar'
import { ApplyDialog } from './policy-apply-dialog'
import { AdvancedBindings } from './policy-bindings-advanced'
import { bindingsKey, bindingsQuery, notificationRulesQuery, policiesKey, policiesQuery } from './policy-data'
import { PolicyDialog, RecipeList, type PolicyDialogState } from './policy-dialog'
import { bindingPolicy, KINDS, lockWarning, placesLine, placesOf, placeText, RECIPES, summary, type AppRow, type Place } from './policy-logic'

/** The password rules of the settings page are kept as a policy of this name. */
const SETTINGS_POLICY = 'workpass-password-rules'

export function PoliciesPage() {
  const { can } = useAdminAccess()
  // An auditor reads the policies only: where they apply, the notices and every change are the full administrator's.
  return can('GET', '/api/admin/policy-bindings') ? <Manage /> : <ReadOnly />
}

function Frame({ description, actions, children }: { description: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-8">
      <PageHeader title="정책" description={description} actions={actions} />
      {children}
    </div>
  )
}

function Failed({ what }: { what: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>{what}을 불러오지 못했어요.</AlertDescription>
    </Alert>
  )
}

function ReadOnly() {
  const { data, isPending, error } = useQuery(policiesQuery)
  return (
    <Frame description="로그인과 비밀번호에 거는 규칙이에요. 적용한 곳은 최고 관리자만 볼 수 있어요.">
      {error ? (
        <Failed what="정책" />
      ) : isPending ? (
        <Skeleton className="h-24 rounded-lg" />
      ) : data.length === 0 ? (
        <p className="rounded-lg border px-4 py-3 text-[13px] text-ink-2">정책이 없어요.</p>
      ) : (
        <Rows>
          {data.map((policy) => (
            <li key={policy.id} className="flex flex-col px-4 py-3">
              <span className="text-sm font-medium wrap-anywhere text-ink">
                {policy.name}
                {policy.enabled ? null : <span className="ml-2 text-[13px] font-normal text-ink-3">꺼짐</span>}
              </span>
              <span className="text-[13px] break-keep text-ink-2">{summary(policy)}</span>
            </li>
          ))}
        </Rows>
      )}
    </Frame>
  )
}

function Manage() {
  const policies = useQuery(policiesQuery)
  const bindings = useQuery(bindingsQuery)
  const rules = useQuery(notificationRulesQuery)
  const apps = useQuery(appRowsQuery)
  const [dialog, setDialog] = useState<PolicyDialogState>(null)
  const [applying, setApplying] = useState<Policy | null>(null)

  const context: Data = { policies: policies.data ?? [], bindings: bindings.data ?? [], rules: rules.data ?? [], apps: apps.data ?? [] }
  const empty = policies.data?.length === 0
  const notify = RECIPES.find((recipe) => recipe.type === 'event_matcher')!
  // A new form reads the current policies and places: it opens once they are here.
  const ready = policies.data !== undefined && bindings.data !== undefined && rules.data !== undefined

  return (
    <Frame
      description="로그인과 비밀번호에 거는 규칙, 그리고 관리자에게 보내는 알림이에요."
      actions={
        empty ? undefined : (
          <Button className={ROW_BUTTON} disabled={!ready} onClick={() => setDialog({ policy: null })}>
            <PlusIcon data-icon="inline-start" />정책 만들기
          </Button>
        )
      }
    >
      {policies.error ? (
        <Failed what="정책" />
      ) : bindings.error ? (
        <Failed what="적용한 곳" />
      ) : !ready ? (
        <Skeleton className="h-40 rounded-lg" />
      ) : empty ? (
        <section className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">무엇을 하고 싶으세요?</h2>
          <RecipeList onChoose={(recipe) => setDialog({ policy: null, recipe })} onCustom={() => setDialog({ policy: null })} />
        </section>
      ) : (
        <PolicyList {...context} onEdit={(policy) => setDialog({ policy })} onApply={setApplying} />
      )}
      {ready ? <NotificationRules bindings={context.bindings} policies={context.policies} onPick={(rule) => setDialog({ policy: null, recipe: notify, rule })} /> : null}
      {context.bindings.length ? <AdvancedBindings bindings={context.bindings} rules={rules.data} apps={context.apps} /> : null}
      <Picks {...context} />
      <PolicyDialog state={dialog} onClose={() => setDialog(null)} {...context} />
      <ApplyDialog policy={applying ? (context.policies.find((policy) => policy.id === applying.id) ?? applying) : null} onClose={() => setApplying(null)} {...context} />
    </Frame>
  )
}

/** What the lists and dialogs of the page read. */
type Data = { policies: readonly Policy[]; bindings: readonly Binding[]; rules: readonly NotificationRule[]; apps: readonly AppRow[] }

function PolicyList({ policies, bindings, rules, apps, onEdit, onApply }: Data & { onEdit: (policy: Policy) => void; onApply: (policy: Policy) => void }) {
  const queryClient = useQueryClient()
  const [doomed, setDoomed] = useState<Policy | null>(null)
  const [asking, setAsking] = useState<{ policy: Policy; warning: string } | null>(null)

  const turn = useMutation({
    mutationFn: ({ policy, enabled }: { policy: Policy; enabled: boolean }) =>
      apiFetch(`/api/admin/policies/${policy.id}`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
    onSuccess: (_, { policy, enabled }) => {
      setAsking(null)
      toast.success(`${policy.name}: ${enabled ? '켰어요.' : '껐어요.'}`, enabled ? undefined : { action: { label: '되돌리기', onClick: () => turn.mutate({ policy, enabled: true }) } })
    },
    onError: (cause: unknown) => {
      setAsking(null)
      toast.error(koreanText(cause, '상태를 바꾸지 못했어요.'))
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: policiesKey }),
  })

  const remove = useMutation({
    mutationFn: (policy: Policy) => apiFetch(`/api/admin/policies/${policy.id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setDoomed(null)
      toast.success('정책을 삭제했어요.')
    },
    onError: (cause: unknown) => {
      setDoomed(null)
      toast.error(cause instanceof ApiError && cause.status === 409 ? '적용 중인 정책은 삭제할 수 없어요. 먼저 해제해 주세요.' : koreanText(cause, '삭제하지 못했어요.'))
    },
    onSettled: () => Promise.all([policiesKey, bindingsKey].map((queryKey) => queryClient.invalidateQueries({ queryKey }))),
  })

  return (
    <section aria-label="정책 목록">
      <Rows>
        {policies.map((policy) => {
          const places = placesOf(policy, bindings, { rules, apps })
          return (
            <PolicyRow
              key={policy.id}
              policy={policy}
              places={places}
              checked={turn.isPending && turn.variables.policy.id === policy.id ? turn.variables.enabled : policy.enabled}
              busy={turn.isPending}
              onToggle={(enabled) => {
                const warning = enabled ? lockWarning(policy.type, places.filter((place) => !place.off).map((place) => place.target)) : null
                if (warning) setAsking({ policy, warning })
                else turn.mutate({ policy, enabled })
              }}
              onEdit={() => onEdit(policy)}
              onApply={() => onApply(policy)}
              onDelete={() => setDoomed(policy)}
            />
          )
        })}
      </Rows>
      <ConfirmDialog
        open={asking !== null}
        title={`${asking?.policy.name ?? ''} 정책을 켤까요?`}
        description={asking?.warning ?? ''}
        confirmLabel="켜기"
        pending={turn.isPending}
        onConfirm={() => asking && turn.mutate({ policy: asking.policy, enabled: true })}
        onCancel={() => setAsking(null)}
      />
      <ConfirmDialog
        open={doomed !== null}
        title={`${doomed?.name ?? ''} 정책을 삭제할까요?`}
        description="되돌릴 수 없어요. 다시 쓰려면 새로 만들어야 해요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => doomed && remove.mutate(doomed)}
        onCancel={() => setDoomed(null)}
      />
    </section>
  )
}

function PolicyRow({
  policy,
  places,
  checked,
  busy,
  onToggle,
  onEdit,
  onApply,
  onDelete,
}: {
  policy: Policy
  places: Place[]
  checked: boolean
  busy: boolean
  onToggle: (enabled: boolean) => void
  onEdit: () => void
  onApply: () => void
  onDelete: () => void
}) {
  const pick = usePickRow(policy.id)
  const problem = places.find((place) => place.problem)?.problem
  const unused = places.length === 0
  return (
    <li {...pick} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
      <span data-pick-cell="" className="flex shrink-0 self-start pt-0.5">
        <PickCheckbox id={policy.id} label={policy.name} />
      </span>
      <button type="button" onClick={onEdit} className="flex min-w-0 flex-1 basis-40 flex-col rounded-sm text-left outline-none focus-visible:shadow-(--focus-ring)">
        <span className="text-sm font-medium wrap-anywhere text-ink">
          {policy.name}
          {policy.name === SETTINGS_POLICY ? <span className="ml-2 text-[13px] font-normal text-ink-3">설정의 비밀번호 규칙</span> : null}
        </span>
        <span className="text-[13px] break-keep text-ink-2">
          <span className="sr-only">{KINDS[policy.type]?.title}: </span>
          {summary(policy)}
        </span>
        {unused ? (
          <span className="text-[13px] text-warn-text">어디에도 적용하지 않아서 아무것도 하지 않아요</span>
        ) : (
          <span className="text-[13px] wrap-anywhere text-ink-3">적용: {placesLine(places)}</span>
        )}
        {problem ? <span className="text-[13px] text-danger-text">{problem}</span> : null}
      </button>
      <div className="ml-auto flex shrink-0 items-center gap-2">
        {unused ? (
          <Button variant="outline" size="sm" className={ROW_BUTTON} aria-label={`${policy.name} 적용하기`} onClick={onApply}>
            적용하기
          </Button>
        ) : null}
        <span className="flex min-h-10 items-center md:min-h-0">
          {/* Held, not disabled, while it saves: the keyboard keeps its place. */}
          <Switch aria-label={`${policy.name} 사용`} checked={checked} aria-disabled={busy} className="aria-disabled:opacity-60" onCheckedChange={(on) => !busy && onToggle(on)} />
        </span>
        <RowMenu label={policy.name}>
          <DropdownMenuItem onSelect={onEdit}>편집</DropdownMenuItem>
          <DropdownMenuItem onSelect={onApply}>적용할 곳</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" disabled={!unused} onSelect={onDelete}>
            {unused ? '삭제' : '삭제 (먼저 적용을 해제해요)'}
          </DropdownMenuItem>
        </RowMenu>
      </div>
    </li>
  )
}

/**
 * The picks of the page's lists (each its own list, so picking in one lets go of the other's): ⌘A takes the
 * list being picked in, policies when nothing is, and each list's bar rises from the foot of the page.
 */
function Picks({ policies, bindings, rules, apps }: Data) {
  const policyIds = useMemo(() => policies.map((policy) => policy.id), [policies])
  const bindingIds = useMemo(() => bindings.map((binding) => binding.id), [bindings])

  useSelectAll(() => {
    const picked = getPicked()
    if (bindingIds.some((id) => picked.has(id))) return bindingIds
    if (picked.size && !policyIds.some((id) => picked.has(id))) return visibleRowIds()
    return policyIds
  })
  usePrunePicks(policies.length ? policyIds : undefined)
  usePrunePicks(bindings.length ? bindingIds : undefined)

  const describe = (binding: Binding): PickTarget => ({ key: binding.id, label: `${placeText(binding, { rules, apps })} · ${bindingPolicy(binding)}` })

  return (
    <>
      <PoliciesBulkBar policies={policies} bindings={bindings} />
      <BindingsBulkBar bindings={bindings} describe={describe} />
    </>
  )
}
