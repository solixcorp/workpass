import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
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
  FALLBACK_MFA_METHODS,
  rulesApart,
  subjectsOf,
  tightens,
  type AccessPolicy,
  type PolicyApp,
} from './app-access'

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
  groups: [],
  requiredAccount: null,
})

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
  const [draft, setDraft] = useState<AccessPolicy | null>(null)
  const [asking, setAsking] = useState<AccessPolicy | null>(null)
  const [ttlMinutes, setTtlMinutes] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [clearing, setClearing] = useState(false)

  const stored = useQuery({ ...appAccessQuery(app ?? { slug: '', name: '', protocol: 'bookmark' }), enabled: app !== null })

  useEffect(() => {
    // Without the stored policy the form would start from the defaults and save them over it.
    if (!app || !stored.data) {
      setDraft(null)
      return
    }
    // Only one of the two may be there; what is enforced today must not vanish from the form.
    const base = { ...(stored.data.policy ?? stored.data.atGate ?? DEFAULT_POLICY(subject)), subject }
    setDraft(base)
    setTtlMinutes(base.sessionTtlSeconds ? String(Math.round(base.sessionTtlSeconds / 60)) : '')
    setFailure(null)
  }, [app, subject, stored.data])

  const mfaMethods = stored.data?.methods ?? FALLBACK_MFA_METHODS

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
      onClose()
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
      onClose()
    },
    onError: () => {
      setClearing(false)
      setFailure('지우지 못했어요.')
    },
  })

  function update(patch: Partial<AccessPolicy>) {
    setDraft((current) => (current ? { ...current, ...patch } : current))
  }

  function toggleMethod(key: string, on: boolean) {
    if (!draft) return
    const current = new Set(draft.allowedMethods.split(',').filter(Boolean))
    if (on) current.add(key)
    else current.delete(key)
    update({ allowedMethods: [...current].join(',') })
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!draft) return
    setFailure(null)
    const minutes = ttlMinutes.trim()
    let sessionTtlSeconds: number | null = null
    if (minutes) {
      const value = Number(minutes)
      if (!Number.isInteger(value) || value < 1 || value > 720) {
        setFailure('세션 시간은 1분에서 720분(12시간) 사이의 정수로 입력하세요.')
        return
      }
      sessionTtlSeconds = value * 60
    }
    if (!draft.allowedMethods) {
      setFailure('로그인 방식을 하나 이상 허용하세요.')
      return
    }
    const next = { ...draft, sessionTtlSeconds }
    const before = stored.data?.atGate ?? stored.data?.policy ?? null
    if (tightens(before, next)) setAsking(next)
    else save.mutate(next)
  }

  const methods = new Set(draft?.allowedMethods.split(',').filter(Boolean))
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
    <Dialog open={app !== null} onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{app?.name} 로그인 조건</DialogTitle>
          <DialogDescription>이 앱을 열 때 어떻게 로그인해 있어야 하는지 정해요.</DialogDescription>
        </DialogHeader>

        {stored.error ? (
          <Alert variant="destructive">
            <AlertDescription>조건을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : !draft ? (
          <Skeleton className="h-48 rounded-lg" />
        ) : (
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
              </FieldSet>

              <Toggle id="require-mfa" label="2차 인증 필수" hint="2차 인증을 마친 사람만 열 수 있어요." checked={draft.requireMfa} onChange={(on) => update({ requireMfa: on })} />

              {draft.requireMfa ? (
                <FieldSet>
                  <FieldLegend variant="label">인정할 2차 인증 방식</FieldLegend>
                  <FieldDescription>
                    고른 방식 중 하나로 확인한 세션만 이 앱을 열 수 있어요. 하나도 고르지 않으면 사용자가 가진 어떤 방식이든 돼요. 사용자가 고른 방식을 하나도 갖고 있지 않으면 이 앱을 열 수 없으니, 먼저 보안 설정에서 등록하게 안내하세요.
                  </FieldDescription>
                  <FieldGroup className="gap-3">
                    {mfaMethods.map((method) => (
                      <Field key={method.id} orientation="horizontal">
                        <Checkbox
                          id={`mfa-method-${method.id}`}
                          disabled={!method.enabledGlobally}
                          checked={(draft.mfaMethods ?? []).includes(method.id)}
                          onCheckedChange={(on) =>
                            setDraft((current) => {
                              if (!current) return current
                              const rest = (current.mfaMethods ?? []).filter((id) => id !== method.id)
                              return { ...current, mfaMethods: on === true ? [...rest, method.id] : rest }
                            })
                          }
                        />
                        <FieldLabel htmlFor={`mfa-method-${method.id}`}>
                          {method.label}
                          {!method.enabledGlobally ? <span className="ml-2 text-xs font-normal text-ink-3">조직 설정에서 꺼져 있음</span> : null}
                        </FieldLabel>
                      </Field>
                    ))}
                  </FieldGroup>
                </FieldSet>
              ) : null}

              <details open={draft.enforcementMode === 'observe' || Boolean(ttlMinutes)}>
                <summary className="cursor-pointer py-1 text-[13px] text-ink-2">고급 설정</summary>
                <FieldGroup className="pt-3">
                  <Toggle
                    id="observe"
                    label="기록만 하기"
                    hint="조건에 맞지 않아도 막지 않고 기록만 남겨요."
                    checked={draft.enforcementMode === 'observe'}
                    onChange={(on) => update({ enforcementMode: on ? 'observe' : 'enforce' })}
                  />
              <Field data-invalid={failure ? true : undefined}>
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
                    value={ttlMinutes}
                    onChange={(event) => setTtlMinutes(event.target.value)}
                  />
                  <span className="text-sm text-ink-2">분</span>
                </div>
                <FieldDescription>비워 두면 제한하지 않아요. 최대 720분이에요.</FieldDescription>
              </Field>
                </FieldGroup>
              </details>
              <div aria-live="polite">{failure ? <FieldError>{failure}</FieldError> : null}</div>
            </FieldGroup>
          </form>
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
            <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" form="app-policy" disabled={busy || !draft}>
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
