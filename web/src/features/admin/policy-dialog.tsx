import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRightIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { DisclosureSummary } from '@/components/disclosure-summary'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { sessionsQuery } from '@/features/security/lists'
import { ApiError, apiFetch } from '@/lib/api'
import { koreanText, nameProblem } from '@/lib/governance'
import type { Binding, NotificationRule, Policy, PolicyType } from '@/lib/policies'
import { applyPolicy, bindingsKey, policiesKey, rulesKey } from './policy-data'
import {
  countryList,
  countryName,
  EMPTY,
  EVENTS,
  freeName,
  KIND_ORDER,
  KINDS,
  leavesOut,
  lockWarning,
  NO_TARGET,
  RECIPES,
  targetProblem,
  toConfig,
  toDraft,
  writtenDraft,
  placesFor,
  type AppRow,
  type Draft,
  type Recipe,
  type Target,
} from './policy-logic'
import { TargetFields } from './policy-target-fields'

/** Open for a new policy (a recipe already chosen, and the notice it is for), or to change one. */
export type PolicyDialogState = { policy: Policy | null; recipe?: Recipe; rule?: string } | null

type Context = { policies: readonly Policy[]; bindings: readonly Binding[]; rules: readonly NotificationRule[]; apps: readonly AppRow[] }

export function PolicyDialog({ state, onClose, ...context }: { state: PolicyDialogState; onClose: () => void } & Context) {
  const [shown, setShown] = useState<{ state: NonNullable<PolicyDialogState>; turn: number } | null>(null)
  const [busy, setBusy] = useState(false)
  // Each opening starts a fresh form; the last one stays on screen while the dialog fades out.
  if (state && state !== shown?.state) setShown({ state, turn: (shown?.turn ?? 0) + 1 })
  return (
    <Dialog open={state !== null} onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="sm:max-w-lg">
        {shown ? <Body key={shown.turn} {...shown.state} {...context} onClose={onClose} onBusy={setBusy} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function Body({ policy, recipe, rule, onClose, onBusy, ...context }: NonNullable<PolicyDialogState> & Context & { onClose: () => void; onBusy: (busy: boolean) => void }) {
  const [chosen, setChosen] = useState<Recipe | 'custom' | null>(recipe ?? null)
  if (policy) return <PolicyForm policy={policy} onClose={onClose} onBusy={onBusy} {...context} />
  if (!chosen) {
    return (
      <>
        <DialogHeader>
          <DialogTitle>어떤 정책을 만들까요?</DialogTitle>
          <DialogDescription>고른 뒤에 조건과 적용할 곳을 정해요.</DialogDescription>
        </DialogHeader>
        <RecipeList onChoose={setChosen} onCustom={() => setChosen('custom')} />
      </>
    )
  }
  return <PolicyForm recipe={chosen === 'custom' ? null : chosen} rule={rule} back={recipe ? undefined : () => setChosen(null)} onClose={onClose} onBusy={onBusy} {...context} />
}

/** The things one comes to do, each a row. Also the whole page while there is no policy yet. */
export function RecipeList({ onChoose, onCustom }: { onChoose: (recipe: Recipe) => void; onCustom: () => void }) {
  const row = (key: string, title: string, help: string, onClick: () => void) => (
    <li key={key}>
      <button type="button" onClick={onClick} className="flex w-full items-center gap-3 px-4 py-3 text-left outline-none hover:bg-tint focus-visible:bg-tint focus-visible:shadow-(--focus-ring)">
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="text-sm font-medium text-ink">{title}</span>
          <span className="text-[13px] break-keep text-ink-2">{help}</span>
        </span>
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
      </button>
    </li>
  )
  return (
    <ul className="flex flex-col divide-y overflow-hidden rounded-lg border">
      {RECIPES.map((recipe) => row(recipe.type, recipe.title, recipe.help, () => onChoose(recipe)))}
      {row('custom', '직접 만들기', '비밀번호 조건이나 식처럼 다른 종류를 골라요.', onCustom)}
    </ul>
  )
}

const DEFAULT_PLACE: Record<PolicyType, Target['target']> = {
  reputation: 'login',
  geoip: 'login',
  password_expiry: 'login',
  password_uniqueness: 'password_entry',
  password: 'password_entry',
  event_matcher: 'notification_rule',
  expression: 'none',
}

function PolicyForm({
  policy,
  recipe,
  rule,
  back,
  onClose,
  onBusy,
  policies,
  bindings,
  rules,
  apps,
}: Context & { policy?: Policy; recipe?: Recipe | null; rule?: string; back?: () => void; onClose: () => void; onBusy: (busy: boolean) => void }) {
  const queryClient = useQueryClient()
  const sessions = useQuery(sessionsQuery)
  const here = sessions.data?.find((session) => session.current)?.location?.country ?? null
  const taken = policies.map((entry) => entry.name)

  const [type, setType] = useState<PolicyType>(policy?.type ?? recipe?.type ?? 'password')
  const [name, setName] = useState(recipe ? freeName(recipe.name, taken) : '')
  const [start] = useState<Draft>(() => (policy ? toDraft(policy) : { ...EMPTY[type], ...(type === 'geoip' ? { countries: here ?? 'KR' } : {}) }))
  const [draft, setDraft] = useState<Draft>(start)
  const [to, setTo] = useState<Target>({ ...NO_TARGET, target: recipe?.target ?? DEFAULT_PLACE[type], rule: rule ?? 'new' })
  const [any, setAny] = useState(true)
  const [failure, setFailure] = useState<string | null>(null)
  const [asking, setAsking] = useState<Record<string, unknown> | null>(null)

  const applied = policy ? bindings.filter((binding) => binding.policyId === policy.id && binding.enabled).map((binding) => binding.target) : []
  const warning = policy ? (policy.enabled ? lockWarning(type, applied) : null) : to.target === 'none' ? null : lockWarning(type, [to.target])
  const changed = !policy || JSON.stringify(draft) !== JSON.stringify(start)

  const save = useMutation({
    mutationFn: async (config: Record<string, unknown>) => {
      if (policy) {
        await apiFetch(`/api/admin/policies/${policy.id}`, { method: 'PUT', body: JSON.stringify({ config }) })
        return '정책을 저장했어요.'
      }
      const { policy: made } = await apiFetch<{ policy: Policy }>('/api/admin/policies', { method: 'POST', body: JSON.stringify({ name: name.trim(), type, config }) })
      if (to.target === 'none') return '정책을 만들었어요. 아직 어디에도 적용하지 않았어요.'
      try {
        await applyPolicy(made.id, to, bindings, rules, any)
      } catch (cause) {
        toast.error(`정책은 만들었지만 적용하지 못했어요. ${koreanText(cause, '목록에서 다시 적용해 주세요.')}`)
        return null
      }
      return to.target === 'notification_rule' ? '알림을 만들었어요.' : '정책을 만들어 적용했어요.'
    },
    onMutate: () => onBusy(true),
    onSuccess: (message) => {
      if (message) toast.success(message)
      onClose()
    },
    onError: (cause: unknown) => {
      setAsking(null)
      if (cause instanceof ApiError && cause.status === 409) setFailure('같은 이름의 정책이 이미 있어요.')
      else setFailure(koreanText(cause, '저장하지 못했어요. 값을 확인해 주세요.'))
    },
    onSettled: async () => {
      onBusy(false)
      await Promise.all([policiesKey, bindingsKey, rulesKey].map((queryKey) => queryClient.invalidateQueries({ queryKey })))
    },
  })

  function set(key: string, value: string | boolean) {
    setDraft((current) => ({ ...current, [key]: value }))
    setFailure(null)
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!changed) return
    let config: Record<string, unknown>
    try {
      if (!policy) {
        const wrong = nameProblem(name) ?? (taken.includes(name.trim()) ? '같은 이름의 정책이 이미 있어요.' : targetProblem(to))
        if (wrong) throw new Error(wrong)
      }
      config = toConfig(type, draft, policy?.config ?? {})
    } catch (error) {
      setFailure((error as Error).message)
      return
    }
    setFailure(null)
    if (warning) setAsking(config)
    else save.mutate(config)
  }

  const number = (key: string, label: string, unit: string, hint?: string) => (
    <Field>
      <FieldLabel htmlFor={`policy-${key}`}>{label}</FieldLabel>
      <span className="flex items-center gap-2 text-sm text-ink-2">
        <Input id={`policy-${key}`} type="number" inputMode="numeric" className="w-28" value={String(draft[key] ?? '')} onChange={(event) => set(key, event.target.value)} />
        {unit}
      </span>
      {hint ? <FieldDescription>{hint}</FieldDescription> : null}
    </Field>
  )
  const text = (key: string, label: string, props: { placeholder?: string; hint?: string; mono?: boolean } = {}) => (
    <Field>
      <FieldLabel htmlFor={`policy-${key}`}>{label}</FieldLabel>
      <Input
        id={`policy-${key}`}
        autoComplete="off"
        spellCheck={false}
        placeholder={props.placeholder}
        className={props.mono ? 'font-mono' : undefined}
        value={String(draft[key] ?? '')}
        onChange={(event) => set(key, event.target.value)}
      />
      {props.hint ? <FieldDescription>{props.hint}</FieldDescription> : null}
    </Field>
  )
  const toggle = (key: string, label: string, hint: string) => (
    <Field orientation="horizontal">
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <FieldLabel htmlFor={`policy-${key}`}>{label}</FieldLabel>
        <FieldDescription>{hint}</FieldDescription>
      </span>
      <Switch id={`policy-${key}`} checked={draft[key] === true} onCheckedChange={(on) => set(key, on)} />
    </Field>
  )

  const picked = String(draft.events ?? '').split(' ').filter(Boolean)
  const countries = countryList(String(draft.countries ?? ''))

  return (
    <>
      <DialogHeader>
        <DialogTitle>{policy ? `${policy.name} 편집` : (recipe?.title ?? '직접 만들기')}</DialogTitle>
        <DialogDescription>{KINDS[type].help}</DialogDescription>
      </DialogHeader>
      <form id="policy-form" onSubmit={submit} noValidate>
        <FieldGroup>
          {!policy && !recipe ? (
            <Field>
              <FieldLabel htmlFor="policy-type">종류</FieldLabel>
              <Select
                value={type}
                onValueChange={(value) => {
                  const next = value as PolicyType
                  setType(next)
                  setDraft({ ...EMPTY[next], ...(next === 'geoip' ? { countries: here ?? 'KR' } : {}) })
                  setTo((current) => ({ ...current, target: DEFAULT_PLACE[next] }))
                  setFailure(null)
                }}
              >
                <SelectTrigger id="policy-type" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {KIND_ORDER.map((entry) => (
                      <SelectItem key={entry} value={entry}>
                        {KINDS[entry].title}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          ) : null}

          {type === 'reputation' ? (
            <>
              {'failures' in draft
                ? number('failures', '몇 번 실패하면 막을까요', '번', '성공하면 한 번씩 줄고, 기록은 시간이 지나면(보통 36시간) 사라져요.')
                : number('threshold', '막을 점수', '이하', '실패는 -1점, 성공은 +1점이에요.')}
              <Field>
                <FieldLabel htmlFor="policy-check">무엇을 셀까요</FieldLabel>
                <Select value={String(draft.check)} onValueChange={(value) => set('check', value)}>
                  <SelectTrigger id="policy-check" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="both">접속한 IP와 계정 모두</SelectItem>
                      <SelectItem value="ip">접속한 IP</SelectItem>
                      <SelectItem value="username">계정 (같은 IP에서)</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </>
          ) : null}

          {type === 'geoip' ? (
            <>
              {text('countries', '허용할 나라', {
                placeholder: 'KR, JP',
                hint: countries.length ? countries.map(countryName).join(', ') : '두 글자 코드를 쉼표로 구분해요.',
              })}
              {leavesOut(String(draft.countries), String(draft.asns), here) ? (
                <p role="alert" className="text-[13px] text-destructive">
                  지금 접속한 나라({countryName(here!)})가 빠져 있어요. 적용하면 나도 로그인할 수 없어요.
                </p>
              ) : null}
              <details open={Boolean(start.asns || start.maxDistanceKm || start.checkImpossibleTravel)}>
                <DisclosureSummary className="py-1 text-[13px] text-ink-2">고급 설정</DisclosureSummary>
                <FieldGroup className="pt-3">
                  {text('asns', '허용할 통신망 번호', { placeholder: '4766, 9318', mono: true, hint: 'ASN 번호예요. 위 나라가 아니어도 이 통신망이면 통과해요.' })}
                  {number('maxDistanceKm', '평소 위치에서 허용할 거리', 'km', '비워 두면 거리를 보지 않아요.')}
                  {toggle('checkImpossibleTravel', '갈 수 없는 거리 차단', '직전 로그인에서 그 시간에 갈 수 없는 곳이면 막아요.')}
                </FieldGroup>
              </details>
            </>
          ) : null}

          {type === 'password_expiry' ? (
            <>
              {number('days', '비밀번호를 쓸 수 있는 기간', '일')}
              {toggle('denyOnly', '로그인만 막기', '새 비밀번호를 정하는 화면으로 이어 주지 않아요.')}
            </>
          ) : null}

          {type === 'password_uniqueness' ? number('count', '다시 못 쓰는 최근 비밀번호', '개') : null}

          {type === 'password' ? (
            <>
              {number('minLength', '최소 길이', '자', '비밀번호 설정 화면의 규칙으로도 정할 수 있어요.')}
              {toggle('checkHibp', '유출된 비밀번호 거절', '유출 목록에 있는 비밀번호를 못 써요.')}
              {toggle('checkStrength', '쉬운 비밀번호 거절', '추측하기 쉬운 비밀번호를 못 써요.')}
            </>
          ) : null}

          {type === 'event_matcher' ? (
            'events' in draft ? (
              <FieldSet className="gap-2">
                <FieldLegend variant="label">어떤 일을 알릴까요</FieldLegend>
                <div className="flex flex-col">
                  {EVENTS.map((event) => (
                    <label key={event.action} className="flex min-h-10 cursor-pointer items-center gap-2.5 text-sm sm:min-h-8">
                      <Checkbox
                        checked={picked.includes(event.action)}
                        onCheckedChange={(on) => set('events', EVENTS.map((entry) => entry.action).filter((action) => (action === event.action ? on === true : picked.includes(action))).join(' '))}
                      />
                      {event.label}
                    </label>
                  ))}
                </div>
                <FieldDescription>관리자의 로그인 실패만 따로 고를 수는 없어요.</FieldDescription>
                <div>
                  <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => setDraft(writtenDraft(draft))}>
                    조건 직접 쓰기
                  </Button>
                </div>
              </FieldSet>
            ) : (
              <>
                {text('action', '감사 기록의 동작 이름', { placeholder: 'authentication.opaque.login', mono: true })}
                {text('app', '분류 (동작 이름의 첫 부분)', { placeholder: 'authentication', mono: true })}
                {text('clientIp', '접속한 IP', { mono: true })}
                {text('query', '질의', { mono: true, placeholder: 'action startswith "identity."', hint: '입력한 조건이 모두 맞을 때 알려요.' })}
              </>
            )
          ) : null}

          {type === 'expression' ? (
            <Field>
              <FieldLabel htmlFor="policy-expression">식</FieldLabel>
              <Textarea id="policy-expression" rows={6} spellCheck={false} className="font-mono text-xs" value={String(draft.expression)} onChange={(event) => set('expression', event.target.value)} />
              <FieldDescription>참이면 통과해요. 저장할 때 문법을 검사해요.</FieldDescription>
            </Field>
          ) : null}

          {policy ? null : (
            <>
              {placesFor(type).length ? <TargetFields type={type} value={to} onChange={(next) => (setTo(next), setFailure(null))} apps={apps} rules={rules} bindings={bindings} taken={new Set()} later={type !== 'event_matcher' || !rule} any={any} onAny={setAny} /> : null}
              <Field>
                <FieldLabel htmlFor="policy-name">정책 이름</FieldLabel>
                <Input id="policy-name" autoComplete="off" spellCheck={false} maxLength={64} value={name} onChange={(event) => (setName(event.target.value), setFailure(null))} />
                <FieldDescription>영문, 숫자, 점, 밑줄, 하이픈</FieldDescription>
              </Field>
            </>
          )}

          <div aria-live="polite">{failure ? <FieldError>{failure}</FieldError> : null}</div>
        </FieldGroup>
      </form>
      <DialogFooter>
        {back ? (
          <Button type="button" variant="ghost" className="sm:mr-auto" onClick={back} disabled={save.isPending}>
            뒤로
          </Button>
        ) : null}
        <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>
          취소
        </Button>
        <Button type="submit" form="policy-form" disabled={save.isPending || !changed || (!policy && !name.trim())}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          {policy ? '저장' : '만들기'}
        </Button>
      </DialogFooter>
      <ConfirmDialog
        open={asking !== null}
        title={policy ? '바꾼 조건을 바로 적용할까요?' : '만들고 바로 적용할까요?'}
        description={warning ?? ''}
        confirmLabel={policy ? '저장' : '적용'}
        pending={save.isPending}
        onConfirm={() => asking && save.mutate(asking)}
        onCancel={() => setAsking(null)}
      />
    </>
  )
}
