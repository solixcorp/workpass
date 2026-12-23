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
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { ApiError, apiFetch } from '@/lib/api'
import { canHoldRules, gateSubject, groupsQuery } from '@/lib/integrations'

type Policy = {
  subject: string
  allowedMethods: string
  sessionTtlSeconds: number | null
  bypassWindowSeconds: number
  enforcementMode: 'enforce' | 'observe'
  requireMfa: boolean
  /** Which second factors count for this app; empty means any the person has. */
  mfaMethods?: string[]
  groups: string[]
  requiredAccount: string | null
}

export type PolicyApp = { slug: string; name: string; protocol: string; binding?: string | null; protected?: boolean }

const METHODS = [
  { key: 'password', label: '비밀번호' },
  { key: 'passkey', label: '패스키' },
] as const

type MfaMethod = { id: string; label: string; enabledGlobally: boolean }

/** Used until the server says which methods exist and which are switched on. */
const FALLBACK_MFA_METHODS: MfaMethod[] = [
  { id: 'totp', label: '인증 앱(TOTP)', enabledGlobally: true },
  { id: 'hotp', label: '보안 토큰(HOTP)', enabledGlobally: true },
  { id: 'duo', label: 'Duo', enabledGlobally: true },
  { id: 'passkey', label: '패스키', enabledGlobally: true },
  { id: 'email', label: '이메일 코드', enabledGlobally: true },
  { id: 'sms', label: '문자(SMS) 코드', enabledGlobally: true },
]

const DEFAULT_POLICY = (subject: string): Policy => ({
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

/** What the two stored copies of an app's rules are compared by. */
const rulesOf = ({ allowedMethods, sessionTtlSeconds, enforcementMode, requireMfa, mfaMethods, groups, requiredAccount }: Policy) =>
  JSON.stringify([allowedMethods.split(',').sort(), sessionTtlSeconds, enforcementMode, requireMfa, [...(mfaMethods ?? [])].sort(), [...groups].sort(), requiredAccount])

/** Who can open an app and how they must have signed in: groups, methods, second factor, session length. */
export function AppPolicyDialog({ app, onClose }: { app: PolicyApp | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const subject = app ? `app:${app.slug}` : ''
  // The portal reads the rules of the app, its sign-in gate those of its connection: both are kept the same, as the
  // assignment does. WorkPass's own gate lets people into WorkPass itself, so it is not touched from here.
  const connection = app && !app.protected ? gateSubject(app.protocol, app.binding) : null
  const gate = canHoldRules(connection) ? connection : null
  const [draft, setDraft] = useState<Policy | null>(null)
  const [ttlMinutes, setTtlMinutes] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [clearing, setClearing] = useState(false)

  const stored = useQuery({
    queryKey: ['admin', 'app-policy', subject],
    enabled: app !== null,
    queryFn: async () => {
      const { policies, availableMfaMethods } = await apiFetch<{ policies: Policy[]; availableMfaMethods?: MfaMethod[] }>('/api/admin/app-access-policies')
      return {
        policy: policies.find((policy) => policy.subject === subject) ?? null,
        atGate: policies.find((policy) => policy.subject === gate) ?? null,
        methods: availableMfaMethods ?? FALLBACK_MFA_METHODS,
      }
    },
  })

  const groups = useQuery({ ...groupsQuery, enabled: app !== null })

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

  const save = useMutation({
    // The gate first: a failure in between leaves the app shown to someone who cannot enter, not the other way round.
    mutationFn: async (policy: Policy) => {
      for (const target of gate ? [gate, subject] : [subject]) {
        await apiFetch('/api/admin/app-access-policies', { method: 'PUT', body: JSON.stringify({ ...policy, subject: target }) })
      }
    },
    onSuccess: async () => {
      toast.success('접근 정책을 저장했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'app-policy', subject] })
      onClose()
    },
    onError: (cause: unknown) => setFailure(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '저장하지 못했어요.'),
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
      toast.success('접근 정책을 지웠어요. 로그인한 모든 사용자가 열 수 있어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'app-policy', subject] })
      onClose()
    },
    onError: () => {
      setClearing(false)
      setFailure('정책을 지우지 못했어요.')
    },
  })

  function update(patch: Partial<Policy>) {
    setDraft((current) => (current ? { ...current, ...patch } : current))
  }

  function toggleMethod(key: string, on: boolean) {
    if (!draft) return
    const current = new Set(draft.allowedMethods.split(',').filter(Boolean))
    if (on) current.add(key)
    else current.delete(key)
    update({ allowedMethods: [...current].join(',') })
  }

  function toggleGroup(id: string, on: boolean) {
    if (!draft) return
    update({ groups: on ? [...draft.groups, id] : draft.groups.filter((group) => group !== id) })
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
    save.mutate({ ...draft, sessionTtlSeconds })
  }

  const methods = new Set(draft?.allowedMethods.split(',').filter(Boolean))
  const busy = save.isPending || clear.isPending
  const { policy: inPortal = null, atGate = null } = stored.data ?? {}
  const apart = gate !== null && (inPortal || atGate) && (!inPortal || !atGate || rulesOf(inPortal) !== rulesOf(atGate))
  const note = app?.protected
    ? '여기서 정한 조건은 앱 목록에 보이는지만 정해요. WorkPass 로그인 자체의 조건은 정책 메뉴에서 정하세요.'
    : connection && !gate
      ? '이 앱의 식별 값에 특수 문자가 있어서 로그인 조건은 저장할 수 없어요. 여기서 정한 조건은 앱 목록에 보이는지만 정해요.'
      : apart
        ? '지금은 앱 목록에 보이는 조건과 실제로 로그인할 때의 조건이 서로 달라요. 저장하면 둘 다 아래 내용으로 맞춰요.'
        : null
  const groupList = groups.data ?? []

  return (
    <Dialog open={app !== null} onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="top-[5svh] flex max-h-[90svh] flex-col overflow-hidden sm:max-w-lg max-sm:top-auto">
        <DialogHeader>
          <DialogTitle>{app?.name} 접근 정책</DialogTitle>
          <DialogDescription>이 앱이 목록에 보이고 로그인할 수 있는 조건이에요. 정책이 없으면 로그인한 모든 사용자가 쓸 수 있어요.</DialogDescription>
        </DialogHeader>

        {stored.error ? (
          <Alert variant="destructive">
            <AlertDescription>정책을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : !draft ? (
          <Skeleton className="h-48 rounded-lg" />
        ) : (
          <form id="app-policy" onSubmit={submit} noValidate className="relative -mx-1 min-h-0 overflow-y-auto px-1 py-1">
            <FieldGroup>
              {note ? (
                <Alert>
                  <AlertDescription>{note}</AlertDescription>
                </Alert>
              ) : null}
              <FieldSet>
                <FieldLegend variant="label">허용할 그룹</FieldLegend>
                <FieldDescription>
                  {groupList.length === 0
                    ? '그룹이 없어요. 그룹 메뉴에서 먼저 만드세요.'
                    : '아무것도 고르지 않으면 모든 사용자가 열 수 있고, 고르면 그 그룹의 멤버만 열 수 있어요.'}
                </FieldDescription>
                {groupList.map((group) => (
                  <Item key={group.id} variant="outline" size="sm">
                    <ItemContent>
                      <ItemTitle>{group.name}</ItemTitle>
                    </ItemContent>
                    <ItemActions>
                      <Switch
                        aria-label={`${group.name} 그룹 허용`}
                        checked={draft.groups.includes(group.id)}
                        onCheckedChange={(on) => toggleGroup(group.id, on)}
                      />
                    </ItemActions>
                  </Item>
                ))}
              </FieldSet>

              <FieldSet>
                <FieldLegend variant="label">허용할 로그인 방식</FieldLegend>
                {METHODS.map((method) => (
                  <Item key={method.key} variant="outline" size="sm">
                    <ItemContent>
                      <ItemTitle>{method.label}</ItemTitle>
                    </ItemContent>
                    <ItemActions>
                      <Switch
                        aria-label={`${method.label} 허용`}
                        checked={methods.has(method.key)}
                        onCheckedChange={(on) => toggleMethod(method.key, on)}
                      />
                    </ItemActions>
                  </Item>
                ))}
              </FieldSet>

              <Item variant="outline" size="sm">
                <ItemContent>
                  <ItemTitle>2차 인증 필수</ItemTitle>
                  <ItemDescription>이 앱을 열 때마다 2차 인증을 마친 세션이어야 해요.</ItemDescription>
                </ItemContent>
                <ItemActions>
                  <Switch aria-label="2차 인증 필수" checked={draft.requireMfa} onCheckedChange={(on) => update({ requireMfa: on })} />
                </ItemActions>
              </Item>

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

              <Item variant="outline" size="sm">
                <ItemContent>
                  <ItemTitle>관찰 모드</ItemTitle>
                  <ItemDescription>켜면 정책이 막을 경우를 기록만 하고 실제로는 막지 않아요. 적용 전 점검용이에요.</ItemDescription>
                </ItemContent>
                <ItemActions>
                  <Switch
                    aria-label="관찰 모드"
                    checked={draft.enforcementMode === 'observe'}
                    onCheckedChange={(on) => update({ enforcementMode: on ? 'observe' : 'enforce' })}
                  />
                </ItemActions>
              </Item>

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
                {failure ? <FieldError>{failure}</FieldError> : null}
              </Field>
            </FieldGroup>
          </form>
        )}

        <DialogFooter className="sm:justify-between">
          <Button
            type="button"
            variant="destructive-ghost"
            disabled={busy || !(inPortal || atGate)}
            onClick={() => setClearing(true)}
          >
            정책 지우기
          </Button>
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
          title={`${app?.name ?? ''} 접근 정책을 지울까요?`}
          description="그룹, 로그인 방식, 2차 인증 조건이 모두 사라지고 로그인한 모든 사용자가 쓸 수 있어요."
          confirmLabel="지우기"
          pending={clear.isPending}
          onConfirm={() => clear.mutate()}
          onCancel={() => setClearing(false)}
        />
      </DialogContent>
    </Dialog>
  )
}
