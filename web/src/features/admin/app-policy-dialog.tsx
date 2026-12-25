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
import { ApiError, apiFetch } from '@/lib/api'
import { assignmentKey } from '@/lib/integrations'
import {
  appAccessQuery,
  rulesApart,
  subjectsOf,
  tightens,
  type AccessPolicy,
  type MfaMethod,
  type PolicyApp,
} from './app-access'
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
  const { portal: subject, connection, gate } = app ? subjectsOf(app) : { portal: '', connection: null, gate: null }
  const [asking, setAsking] = useState<AccessPolicy | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [clearing, setClearing] = useState(false)

  const stored = useQuery({ ...appAccessQuery(app ?? { slug: '', name: '', protocol: 'bookmark' }), enabled: app !== null })

  // Groups are part of these rules: the row that says who may use the app reads them too.
  const refresh = () =>
    Promise.all([['admin', 'app-policy', subject], assignmentKey(app?.slug ?? '')].map((queryKey) => queryClient.invalidateQueries({ queryKey })))

  const save = useMutation({
    // The gate first: a failure in between leaves the app shown to someone who cannot enter, not the other way round.
    mutationFn: async (policy: AccessPolicy) => {
      for (const target of gate ? [gate, subject] : [subject]) {
        await apiFetch('/api/admin/app-access-policies', { method: 'PUT', body: JSON.stringify({ ...policy, subject: target }) })
      }
    },
    onSuccess: async () => {
      setAsking(null)
      toast.success('로그인 조건을 저장했어요.')
      await refresh()
      close()
    },
    onError: (cause: unknown) => {
      setAsking(null)
      setFailure(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '저장하지 못했어요.')
    },
  })

  const clear = useMutation({
    mutationFn: async () => {
      const { policy, atGate } = stored.data!
      for (const target of [policy, atGate]) {
        if (target) await apiFetch(`/api/admin/app-access-policies/${encodeURIComponent(target.subject)}`, { method: 'DELETE' })
      }
    },
    onSuccess: async () => {
      setClearing(false)
      toast.success('조건을 모두 지웠어요. 로그인한 모든 사용자가 열 수 있어요.')
      await refresh()
      close()
    },
    onError: () => {
      setClearing(false)
      setFailure('지우지 못했어요.')
    },
  })

  function submit(next: AccessPolicy) {
    setFailure(null)
    if (tightens(stored.data?.atGate ?? stored.data?.policy ?? null, next)) setAsking(next)
    else save.mutate(next)
  }

  function close() {
    setFailure(null)
    onClose()
  }

  const busy = save.isPending || clear.isPending
  const { policy: inPortal = null, atGate = null } = stored.data ?? {}
  const apart = app !== null && rulesApart(app, inPortal, atGate)
  const note = app?.protected
    ? '여기서 정한 조건은 앱 목록에 보이는지만 정해요. WorkPass 로그인 자체의 조건은 정책 메뉴에서 정하세요.'
    : connection && !gate
      ? '이 앱의 식별 값에 특수 문자가 있어서 로그인 조건은 저장할 수 없어요. 여기서 정한 조건은 앱 목록에 보이는지만 정해요.'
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
            key={`${subject}:${stored.dataUpdatedAt}`}
            initial={startOf(subject, inPortal, atGate)}
            methods={stored.data.methods}
            // Without a sign-in of its own there is no moment at which the app could ask.
            asks={gate !== null}
            note={note}
            failure={failure}
            onSubmit={submit}
          />
        )}

        <DialogFooter className="sm:justify-between">
          {inPortal || atGate ? (
            <Button type="button" variant="destructive-ghost" disabled={busy} onClick={() => setClearing(true)}>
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
          open={clearing}
          title={`${app?.name ?? ''}의 조건을 모두 지울까요?`}
          description="로그인 조건과 그룹 제한이 모두 사라지고, 로그인한 모든 사용자가 쓸 수 있어요."
          confirmLabel="지우기"
          pending={clear.isPending}
          onConfirm={() => clear.mutate()}
          onCancel={() => setClearing(false)}
        />
        <ConfirmDialog
          open={asking !== null}
          title="조건을 더 엄격하게 바꿀까요?"
          description="지금 이 앱을 쓰는 사람 중 새 조건에 맞지 않는 사람은 열 수 없게 돼요."
          confirmLabel="저장"
          pending={save.isPending}
          onConfirm={() => asking && save.mutate(asking)}
          onCancel={() => setAsking(null)}
        />
      </DialogContent>
    </Dialog>
  )
}

function PolicyForm({ initial, methods: mfaMethods, asks, note, failure, onSubmit }: {
  initial: AccessPolicy
  methods: MfaMethod[]
  asks: boolean
  note: string | null
  failure: string | null
  onSubmit: (policy: AccessPolicy) => void
}) {
  const [draft, setDraft] = useState(initial)
  const storedMinutes = initial.sessionTtlSeconds ? String(Math.round(initial.sessionTtlSeconds / 60)) : ''
  const [ttlMinutes, setTtlMinutes] = useState(storedMinutes)
  const [frequency, setFrequency] = useState(() => frequencyOf(initial.mfaMaxAgeSeconds))
  const [problem, setProblem] = useState<{ about: 'methods' | 'frequency' | 'ttl'; text: string } | null>(null)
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
    onSubmit({ ...draft, sessionTtlSeconds, mfaMaxAgeSeconds })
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
