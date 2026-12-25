import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { DisclosureSummary } from '@/components/disclosure-summary'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import type { Place } from '@/features/location/types'
import { locationQuery } from '@/features/location/use-location'
import { ApiError, apiFetch, NetworkError } from '@/lib/api'
import { assignmentKey } from '@/lib/integrations'
import {
  appAccessQuery,
  rulesApart,
  rulesKeyOf,
  subjectsOf,
  tightens,
  type AccessPolicy,
  type MfaMethod,
  type PolicyApp,
} from './app-access'
import { AppLocationCondition, type PlaceDraft, type PlaceRule } from './app-location-condition'
import { frequencyOf, secondsOf } from './mfa-frequency'
import { MfaFrequencyField } from './mfa-frequency-field'
import { MfaMethodsField } from './mfa-methods-field'

const METHODS = [
  { key: 'password', label: '비밀번호' },
  { key: 'passkey', label: '패스키' },
] as const

const DEFAULT_POLICY = (subject: string): AccessPolicy => ({
  subject,
  allowedMethods: 'password,passkey',
  sessionTtlSeconds: null,
  bypassWindowSeconds: 28800,
  enforcementMode: 'enforce',
  requireMfa: false,
  mfaMethods: [],
  mfaMaxAgeSeconds: null,
  groups: [],
  requiredAccount: null,
})

type PolicyChanges = { policy: AccessPolicy | null; location?: { subject: string; rule: PlaceRule | null } }
type LocationCondition = { subject: string; places: Place[]; rule: PlaceRule | null }

function locationRulePath(subject: string, slug: string) {
  return `/api/admin/location/apps/${encodeURIComponent(subject)}?${new URLSearchParams({ app: slug })}`
}

function samePlaceRule(before: PlaceRule | null, after: PlaceRule | null) {
  if (!before || !after) return before === after
  return before.mode === after.mode && before.placeIds.length === after.placeIds.length && before.placeIds.every((id) => after.placeIds.includes(id))
}

class ConditionChangeError extends Error {
  readonly partial: boolean

  constructor(cause: unknown, partial: boolean, action: '저장' | '삭제') {
    const detail = cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message
      : cause instanceof NetworkError ? `${action} 결과를 확인하지 못했어요.` : `${action}하지 못했어요.`
    super(partial ? `조건 중 일부를 ${action}했어요. ${detail}` : detail)
    this.partial = partial
  }
}

async function applyChanges(steps: Array<() => Promise<unknown>>, action: '저장' | '삭제') {
  for (const [index, step] of steps.entries()) {
    try {
      await step()
    } catch (cause) {
      throw new ConditionChangeError(cause, index > 0, action)
    }
  }
}

/**
 * What the form starts from. Only one of the two copies may be there, and what is enforced is what the gate reads.
 * Who may use the app is not in the form, so a limit that only one of them has is kept.
 */
function startOf(subject: string, inPortal: AccessPolicy | null, atGate: AccessPolicy | null): AccessPolicy {
  const base = atGate ?? inPortal ?? DEFAULT_POLICY(subject)
  return {
    ...base,
    subject,
    groups: base.groups.length ? base.groups : (inPortal?.groups ?? []),
    requiredAccount: base.requiredAccount ?? inPortal?.requiredAccount ?? null,
  }
}

/** A yes-or-no of the form: its name and one line on the left, the switch on the right. */
function Toggle({ id, label, hint, checked, onChange }: { id: string; label: string; hint: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <Field orientation="horizontal">
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <FieldDescription>{hint}</FieldDescription>
      </span>
      <Switch id={id} checked={checked} onCheckedChange={onChange} />
    </Field>
  )
}

/** How someone must have signed in to open the app. Who may open it is set on the app's own page. */
export function AppPolicyDialog({ app, onClose }: { app: PolicyApp | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const { portal: subject, connection, gate, location: locationSubject } = app ? subjectsOf(app) : { portal: '', connection: null, gate: null, location: null }
  const [asking, setAsking] = useState<{ subject: string; gate: string | null; changes: PolicyChanges } | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [clearing, setClearing] = useState<{ subject: string; gate: string | null; location: string | null } | null>(null)

  const stored = useQuery({ ...appAccessQuery(app ?? { slug: '', name: '', protocol: 'bookmark' }), enabled: app !== null })
  const view = useQuery({ ...locationQuery, enabled: locationSubject !== null })
  const location: LocationCondition | null = locationSubject && !view.error && view.data?.applications?.some((candidate) => candidate.slug === app?.slug && candidate.subject === locationSubject)
    ? { subject: locationSubject, places: view.data.places, rule: view.data.appRules?.find((rule) => rule.subject === locationSubject) ?? null }
    : null

  // Groups are part of these rules: the row that says who may use the app reads them too.
  const refresh = () => Promise.all([
    ['admin', 'app-policy', subject],
    assignmentKey(app?.slug ?? ''),
    ...(locationSubject ? [locationQuery.queryKey] : []),
  ].map((queryKey) => queryClient.invalidateQueries({ queryKey })))

  async function reportFailure(cause: ConditionChangeError) {
    setFailure(cause.message)
    if (cause.partial) await refresh()
  }

  const save = useMutation({
    mutationFn: ({ policy, location }: PolicyChanges) => {
      const steps: Array<() => Promise<unknown>> = []
      if (location) {
        const path = locationRulePath(location.subject, app!.slug)
        const { rule } = location
        steps.push(() => apiFetch(path, rule ? { method: 'PUT', body: JSON.stringify(rule) } : { method: 'DELETE' }))
      }
      if (policy) for (const target of gate ? [gate, subject] : [subject]) {
        steps.push(() => apiFetch('/api/admin/app-access-policies', { method: 'PUT', body: JSON.stringify({ ...policy, subject: target }) }))
      }
      return applyChanges(steps, '저장')
    },
    onSuccess: async () => {
      setAsking(null)
      toast.success('로그인 조건을 저장했어요.')
      await refresh()
      close()
    },
    onError: (cause: ConditionChangeError) => {
      setAsking(null)
      return reportFailure(cause)
    },
  })

  const clear = useMutation({
    mutationFn: () => {
      const { policy, atGate } = stored.data!
      const steps: Array<() => Promise<unknown>> = []
      for (const target of [policy, atGate]) {
        if (target) steps.push(() => apiFetch(`/api/admin/app-access-policies/${encodeURIComponent(target.subject)}`, { method: 'DELETE' }))
      }
      if (location) steps.push(() => apiFetch(locationRulePath(location.subject, app!.slug), { method: 'DELETE' }))
      return applyChanges(steps, '삭제')
    },
    onSuccess: async () => {
      setClearing(null)
      toast.success('조건을 모두 지웠어요.')
      await refresh()
      close()
    },
    onError: (cause: ConditionChangeError) => {
      setClearing(null)
      return reportFailure(cause)
    },
  })

  function submit(next: AccessPolicy, placeRule: PlaceRule | null | undefined) {
    if (busy) return
    setFailure(null)
    const policy = apart || rulesKeyOf(initial) !== rulesKeyOf(next) ? next : null
    const changes: PolicyChanges = { policy, ...(location && placeRule !== undefined ? { location: { subject: location.subject, rule: placeRule } } : {}) }
    const placeTightens = placeRule?.mode === 'enforce' && (location?.rule?.mode !== 'enforce' || location.rule.placeIds.some((id) => !placeRule.placeIds.includes(id)))
    if ((policy && tightens(atGate ?? inPortal, policy)) || placeTightens) setAsking({ subject, gate, changes })
    else save.mutate(changes)
  }

  function confirmSave() {
    if (!asking) return
    const { changes } = asking
    if (asking.subject !== subject || asking.gate !== gate || (changes.location && changes.location.subject !== location?.subject)) {
      setAsking(null)
      setFailure('앱이나 로그인 연결이 바뀌었어요. 조건을 다시 골라 주세요.')
      return
    }
    save.mutate(changes)
  }

  function confirmClear() {
    if (!clearing) return
    if (!canClear || clearing.subject !== subject || clearing.gate !== gate || clearing.location !== (location?.subject ?? null)) {
      setClearing(null)
      setFailure('조건이 바뀌었어요. 다시 확인해 주세요.')
      return
    }
    clear.mutate()
  }

  function close() {
    setAsking(null)
    setClearing(null)
    setFailure(null)
    onClose()
  }

  const busy = save.isPending || clear.isPending
  const { policy: inPortal = null, atGate = null } = stored.data ?? {}
  const initial = startOf(subject, inPortal, atGate)
  const apart = app !== null && rulesApart(app, inPortal, atGate)
  const locationNote = !locationSubject ? null : view.error ? '장소 조건을 불러오지 못했어요.'
    : !view.data ? '장소 조건을 불러오고 있어요.' : !location ? '이 앱에는 장소 조건을 정할 수 없어요.' : null
  const canClear = !!stored.data && (!locationSubject || (!!view.data && !view.error))
  const note = app?.protected
    ? '여기서 정한 조건은 앱 목록에 보이는지만 정해요. WorkPass 로그인 자체의 조건은 정책 메뉴에서 정하세요.'
    : connection && !gate
      ? location ? '실제 로그인에는 장소 조건만 적용돼요. 다른 조건은 앱 목록에 보이는지만 정해요.'
        : '이 앱의 식별 값에 특수 문자가 있어서 로그인 조건은 저장할 수 없어요. 여기서 정한 조건은 앱 목록에 보이는지만 정해요.'
      : apart
        ? '지금은 앱 목록에 보이는 조건과 실제로 로그인할 때의 조건이 서로 달라요. 저장하면 둘 다 아래 내용으로 맞춰요.'
        : null

  return (
    <Dialog open={app !== null} onOpenChange={(open) => !open && !busy && close()}>
      <DialogContent className="sm:max-w-lg max-sm:[&_[data-slot=dialog-close]]:hidden">
        <DialogHeader className="max-sm:pr-5">
          <DialogTitle>{app?.name} 로그인 조건</DialogTitle>
          <DialogDescription>이 앱을 열 때 어떻게 로그인해 있어야 하는지 정해요.</DialogDescription>
        </DialogHeader>

        {stored.error ? (
          <Alert variant="destructive">
            <AlertDescription>조건을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : !stored.data ? (
          <Skeleton className="h-48 rounded-lg" />
        ) : (
          // Read again, it starts again: the form must never save an older copy over what is stored now.
          <PolicyForm
            key={JSON.stringify([subject, gate, locationSubject, stored.dataUpdatedAt])}
            initial={initial}
            methods={stored.data.methods}
            // Without a sign-in of its own there is no moment at which the app could ask.
            asks={gate !== null}
            note={note}
            location={location}
            locationNote={locationNote}
            busy={busy}
            failure={failure}
            onSubmit={submit}
          />
        )}

        <DialogFooter className="sm:justify-between">
          {inPortal || atGate || location?.rule ? (
            <Button type="button" variant="destructive-ghost" disabled={busy || !canClear} onClick={() => {
              setFailure(null)
              setClearing({ subject, gate, location: location?.subject ?? null })
            }}>
              모든 조건 지우기
            </Button>
          ) : (
            <span />
          )}
          <div className="flex gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={close}>
              취소
            </Button>
            <Button type="submit" form="app-policy" disabled={busy || !stored.data}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </div>
        </DialogFooter>
        <ConfirmDialog
          open={clearing !== null}
          title={`${app?.name ?? ''}의 조건을 모두 지울까요?`}
          description="이 앱에 추가한 로그인 조건과 그룹 제한을 지워요."
          confirmLabel="지우기"
          pending={clear.isPending}
          onConfirm={confirmClear}
          onCancel={() => setClearing(null)}
        />
        <ConfirmDialog
          open={asking !== null}
          title="조건을 더 엄격하게 바꿀까요?"
          description="지금 이 앱을 쓰는 사람 중 새 조건에 맞지 않는 사람은 열 수 없게 돼요."
          confirmLabel="저장"
          pending={save.isPending}
          onConfirm={confirmSave}
          onCancel={() => setAsking(null)}
        />
      </DialogContent>
    </Dialog>
  )
}

function PolicyForm({ initial, methods: mfaMethods, asks, note, location, locationNote, busy, failure, onSubmit }: {
  initial: AccessPolicy
  methods: MfaMethod[]
  asks: boolean
  note: string | null
  location: LocationCondition | null
  locationNote: string | null
  busy: boolean
  failure: string | null
  onSubmit: (policy: AccessPolicy, rule: PlaceRule | null | undefined) => void
}) {
  const [draft, setDraft] = useState(initial)
  const storedMinutes = initial.sessionTtlSeconds ? String(Math.round(initial.sessionTtlSeconds / 60)) : ''
  const [ttlMinutes, setTtlMinutes] = useState(storedMinutes)
  const [frequency, setFrequency] = useState(() => frequencyOf(initial.mfaMaxAgeSeconds))
  const [problem, setProblem] = useState<{ about: 'methods' | 'frequency' | 'ttl' | 'location'; text: string } | null>(null)
  const [locationEdit, setLocationEdit] = useState<PlaceDraft | null>(null)
  const locationDraft = locationEdit ?? { enabled: !!location?.rule, placeIds: location?.rule?.placeIds ?? [], mode: location?.rule?.mode ?? 'enforce' }
  const methods = new Set(draft.allowedMethods.split(',').filter(Boolean))
  const says = (about: NonNullable<typeof problem>['about']) => (problem?.about === about ? problem.text : null)

  function update(patch: Partial<AccessPolicy>) {
    setDraft((current) => ({ ...current, ...patch }))
  }

  function toggleMethod(key: string, on: boolean) {
    const next = new Set(methods)
    if (on) next.add(key)
    else next.delete(key)
    update({ allowedMethods: [...next].join(',') })
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    setProblem(null)
    if (!draft.allowedMethods) return setProblem({ about: 'methods', text: '로그인 방식을 하나 이상 허용하세요.' })
    let { mfaMaxAgeSeconds = null } = draft
    if (draft.requireMfa && asks) {
      const chosen = secondsOf(frequency, initial.mfaMaxAgeSeconds)
      if ('problem' in chosen) {
        document.getElementById('mfa-every-amount')?.focus()
        return setProblem({ about: 'frequency', text: chosen.problem })
      }
      mfaMaxAgeSeconds = chosen.seconds
    }
    const minutes = ttlMinutes.trim()
    // Untouched, it stays as it is stored, to the second.
    let sessionTtlSeconds = minutes === storedMinutes ? initial.sessionTtlSeconds : null
    if (minutes && minutes !== storedMinutes) {
      const value = Number(minutes)
      if (!Number.isInteger(value) || value < 1 || value > 720) {
        document.getElementById('policy-ttl')?.focus()
        return setProblem({ about: 'ttl', text: '세션 시간은 1분에서 720분(12시간) 사이의 정수로 입력하세요.' })
      }
      sessionTtlSeconds = value * 60
    }
    let placeRule: PlaceRule | null | undefined
    if (locationEdit) {
      if (!location) return setProblem({ about: 'location', text: '앱의 장소 조건을 다시 불러와 주세요.' })
      const edited = locationDraft.enabled ? { placeIds: locationDraft.placeIds, mode: locationDraft.mode } : null
      if (!samePlaceRule(location.rule, edited)) {
        if (edited && !edited.placeIds.length) return setProblem({ about: 'location', text: '장소를 하나 이상 골라 주세요.' })
        placeRule = edited
      }
    }
    onSubmit({ ...draft, sessionTtlSeconds, mfaMaxAgeSeconds }, placeRule)
  }

  return (
    <form id="app-policy" onSubmit={submit} noValidate>
      <FieldGroup>
        {note ? (
          <Alert>
            <AlertDescription>{note}</AlertDescription>
          </Alert>
        ) : null}
        <FieldSet className="gap-3">
          <FieldLegend variant="label">허용할 로그인 방식</FieldLegend>
          <div className="flex flex-wrap gap-x-6 gap-y-3">
            {METHODS.map((method) => (
              <Field key={method.key} orientation="horizontal" className="w-auto">
                <Checkbox id={`method-${method.key}`} checked={methods.has(method.key)} onCheckedChange={(on) => toggleMethod(method.key, on === true)} />
                <FieldLabel htmlFor={`method-${method.key}`}>{method.label}</FieldLabel>
              </Field>
            ))}
          </div>
          {says('methods') ? <FieldError>{says('methods')}</FieldError> : null}
        </FieldSet>

        <Toggle id="require-mfa" label="2차 인증 필수" hint="2차 인증을 마친 사람만 열 수 있어요." checked={draft.requireMfa} onChange={(on) => update({ requireMfa: on })} />

        {draft.requireMfa && asks ? (
          <MfaFrequencyField
            value={frequency}
            problem={says('frequency')}
            onChange={(next) => {
              setFrequency(next)
              if (problem?.about === 'frequency') setProblem(null)
            }}
          />
        ) : null}

        {draft.requireMfa ? (
          <MfaMethodsField methods={mfaMethods} value={draft.mfaMethods} onChange={(methods) => update({ mfaMethods: methods })} />
        ) : null}

        {location ? (
          <AppLocationCondition places={location.places} draft={locationDraft} busy={busy} problem={says('location')} onChange={(next) => {
            setLocationEdit(next)
            if (problem?.about === 'location') setProblem(null)
          }} />
        ) : locationNote ? <FieldDescription>{says('location') ?? locationNote}</FieldDescription> : null}

        <details open={draft.enforcementMode === 'observe' || Boolean(ttlMinutes)}>
          <DisclosureSummary className="py-1 text-[13px] text-ink-2">고급 설정</DisclosureSummary>
          <FieldGroup className="pt-3">
            <Toggle
              id="observe"
              label="기록만 하기"
              hint="조건에 맞지 않아도 막지 않고 기록만 남겨요."
              checked={draft.enforcementMode === 'observe'}
              onChange={(on) => update({ enforcementMode: on ? 'observe' : 'enforce' })}
            />
            <Field data-invalid={says('ttl') ? true : undefined}>
              <FieldLabel htmlFor="policy-ttl">세션 시간 제한</FieldLabel>
              <div className="flex items-center gap-2">
                <Input
                  id="policy-ttl"
                  type="number"
                  inputMode="numeric"
                  className="w-32"
                  min={1}
                  max={720}
                  placeholder="제한 없음"
                  aria-invalid={says('ttl') ? true : undefined}
                  value={ttlMinutes}
                  onChange={(event) => setTtlMinutes(event.target.value)}
                />
                <span className="text-sm text-ink-2">분</span>
              </div>
              {says('ttl') ? <FieldError>{says('ttl')}</FieldError> : <FieldDescription>비워 두면 제한하지 않아요. 최대 720분이에요.</FieldDescription>}
            </Field>
          </FieldGroup>
        </details>
        <div aria-live="polite">{failure ? <FieldError>{failure}</FieldError> : null}</div>
      </FieldGroup>
    </form>
  )
}
