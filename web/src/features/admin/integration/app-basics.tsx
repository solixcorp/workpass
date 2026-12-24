import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FieldError } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { ApiError, apiFetch } from '@/lib/api'
import { assignmentKey, assignmentQuery, canHoldRules, gateSubject, groupsQuery, type Assignment } from '@/lib/integrations'
import { NO_GROUPS, type AssignChoice } from '@/lib/new-application'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AppPolicyDialog } from '../app-policy-dialog'
import { addressProblem, ADDRESS_LABELS, appAccessQuery, conditionsSummary, narrows, rulesApart } from '../app-access'
import { AssignmentChooser } from './parts'

export type BasicsApp = {
  slug: string
  name: string
  protocol: string
  binding?: string | null
  launchUrl: string | null
  enabled: boolean
  protected?: boolean
}

const korean = (cause: unknown, fallback: string) => (cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : fallback)

function BasicRow({ title, value, action, children }: { title: string; value: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 sm:flex-nowrap">
      <h3 className="w-full shrink-0 text-sm font-medium text-ink sm:w-40">{title}</h3>
      <div className="min-w-0 flex-1 text-sm wrap-anywhere text-ink-2">
        {value}
        {children}
      </div>
      {action ? <div className="ml-auto flex shrink-0 items-center">{action}</div> : null}
    </div>
  )
}

/** What one comes to an app's page for: turn it on or off, say who may use it and how, and change its address. */
export function AppBasics({ app, service, onChanged }: { app: BasicsApp; service: boolean; onChanged: () => Promise<unknown> }) {
  const { can } = useAdminAccess()
  return (
    <section aria-label="기본 설정" className="flex flex-col divide-y rounded-lg border">
      <PowerRow app={app} editable={can('PATCH', `/api/admin/applications/${app.slug}`)} onChanged={onChanged} />
      {/* A program that signs in as itself has no people, and no page to open. */}
      {service ? null : (
        <>
          {can('GET', `/api/admin/applications/${app.slug}/assignment`) ? <PeopleRow app={app} /> : null}
          {can('GET', '/api/admin/app-access-policies') ? <ConditionsRow app={app} /> : null}
          <AddressRow app={app} editable={can('PATCH', `/api/admin/applications/${app.slug}`) && !app.protected} onChanged={onChanged} />
        </>
      )}
    </section>
  )
}

function PowerRow({ app, editable, onChanged }: { app: BasicsApp; editable: boolean; onChanged: () => Promise<unknown> }) {
  const [asking, setAsking] = useState(false)
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => apiFetch(`/api/admin/applications/${app.slug}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: (_, enabled) => toast.success(enabled ? '앱을 켰어요.' : '앱을 껐어요.'),
    onError: (cause: unknown) => toast.error(korean(cause, '상태를 바꾸지 못했어요.')),
    onSettled: async () => {
      await onChanged()
      setAsking(false)
    },
  })
  const on = toggle.isPending ? toggle.variables : app.enabled

  return (
    <BasicRow
      title="사용"
      value={app.protected ? '항상 켜져 있어요.' : on ? '켜져 있어요.' : '꺼져 있어서 아무도 열 수 없어요.'}
      action={
        editable && !app.protected ? (
          <span className="flex min-h-10 items-center sm:min-h-0">
            <Switch
              aria-label={`${app.name} 사용`}
              checked={on}
              aria-disabled={toggle.isPending}
              className="aria-disabled:opacity-60"
              onCheckedChange={(enabled) => {
                if (toggle.isPending) return
                if (enabled) toggle.mutate(true)
                else setAsking(true)
              }}
            />
          </span>
        ) : null
      }
    >
      <ConfirmDialog
        open={asking}
        title={`${app.name} 앱을 끌까요?`}
        description={`모든 사용자의 앱 목록에서 사라지고 로그인할 수 없게 돼요.${app.protocol === 'oidc' ? ' 지금 이 앱에 로그인해 둔 접근도 끊겨요.' : ''} 설정은 남아서 언제든 다시 켤 수 있어요.`}
        confirmLabel="끄기"
        pending={toggle.isPending}
        onConfirm={() => toggle.mutate(false)}
        onCancel={() => setAsking(false)}
      />
    </BasicRow>
  )
}

function peopleText(stored: Assignment) {
  return stored.mode === 'everyone' ? '조직의 모든 사용자' : `${stored.groups.map((group) => group.name).join(', ')} 그룹`
}

function PeopleRow({ app }: { app: BasicsApp }) {
  const { can } = useAdminAccess()
  const stored = useQuery(assignmentQuery(app.slug))
  const [open, setOpen] = useState(false)
  const editable = can('PUT', `/api/admin/applications/${app.slug}/assignment`)
  return (
    <BasicRow
      title="사용할 수 있는 사람"
      value={stored.error ? '불러오지 못했어요.' : stored.data ? peopleText(stored.data) : '불러오는 중이에요.'}
      action={
        editable && stored.data ? (
          <Button variant="outline" size="sm" className="max-sm:min-h-10" aria-label="사용할 수 있는 사람 바꾸기" onClick={() => setOpen(true)}>
            바꾸기
          </Button>
        ) : null
      }
    >
      {stored.data ? (
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogContent className="sm:max-w-md">
            <PeopleForm app={app} stored={stored.data} onClose={() => setOpen(false)} />
          </DialogContent>
        </Dialog>
      ) : null}
    </BasicRow>
  )
}

function PeopleForm({ app, stored, onClose }: { app: BasicsApp; stored: Assignment; onClose: () => void }) {
  const queryClient = useQueryClient()
  const groups = useQuery(groupsQuery)
  const before = { mode: stored.mode as string, groups: stored.groups.map((group) => group.id) }
  const [choice, setChoice] = useState<AssignChoice>(stored.mode)
  const [selected, setSelected] = useState<string[]>(before.groups)
  const [failure, setFailure] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const takesGroups = canHoldRules(gateSubject(app.protocol, app.binding))
  const after = { mode: choice as string, groups: selected }
  const changed = choice !== before.mode || (choice === 'groups' && [...selected].sort().join() !== [...before.groups].sort().join())
  // The server withdraws what an OIDC app was given on every change of who may open it.
  const signsOut = app.protocol === 'oidc' && app.binding !== null

  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/applications/${app.slug}/assignment`, {
        method: 'PUT',
        body: JSON.stringify(choice === 'groups' ? { mode: 'groups', groups: selected } : { mode: 'everyone' }),
      }),
    onSuccess: async () => {
      toast.success('사용할 수 있는 사람을 바꿨어요.')
      await Promise.all([assignmentKey(app.slug), ['admin', 'app-policy', `app:${app.slug}`]].map((queryKey) => queryClient.invalidateQueries({ queryKey })))
      onClose()
    },
    onError: (cause: unknown) => {
      setAsking(false)
      setFailure(korean(cause, '저장하지 못했어요.'))
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!changed) return
    setFailure(null)
    if (narrows(before, after) || signsOut) setAsking(true)
    else save.mutate()
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{app.name}, 누가 쓸까요?</DialogTitle>
        <DialogDescription>고른 사람의 앱 목록에 보이고, 그 사람만 로그인할 수 있어요.</DialogDescription>
      </DialogHeader>
      <form id="app-people" onSubmit={submit} className="flex flex-col gap-3">
        <AssignmentChooser choice={choice} onChoice={setChoice} groups={groups.data} loading={groups.isPending} failed={groups.isError} selected={selected} onSelected={setSelected} allowLater={false} />
        {choice === 'groups' && !takesGroups ? <p className="text-[13px] text-ink-2">{NO_GROUPS}</p> : null}
        <div aria-live="polite">{failure ? <FieldError>{failure}</FieldError> : null}</div>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>
          취소
        </Button>
        <Button type="submit" form="app-people" disabled={!changed || save.isPending || (choice === 'groups' && (selected.length === 0 || !takesGroups))}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
      <ConfirmDialog
        open={asking}
        title="사용할 수 있는 사람을 바꿀까요?"
        description={[
          narrows(before, after) ? '고르지 않은 사람은 이 앱을 열 수 없게 돼요.' : '',
          signsOut ? '지금 이 앱에 로그인해 둔 접근이 끊겨서 다시 로그인해야 해요.' : '',
        ]
          .filter(Boolean)
          .join(' ')}
        confirmLabel="바꾸기"
        pending={save.isPending}
        onConfirm={() => save.mutate()}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

function ConditionsRow({ app }: { app: BasicsApp }) {
  const { can } = useAdminAccess()
  const stored = useQuery(appAccessQuery(app))
  const [open, setOpen] = useState(false)
  const apart = stored.data ? rulesApart(app, stored.data.policy, stored.data.atGate) : false
  const text = stored.error ? '불러오지 못했어요.' : stored.data ? conditionsSummary(stored.data.atGate ?? stored.data.policy) : '불러오는 중이에요.'
  return (
    <BasicRow
      title="로그인 조건"
      value={text}
      action={
        can('PUT', '/api/admin/app-access-policies') ? (
          <Button variant="outline" size="sm" className="max-sm:min-h-10" aria-label="로그인 조건 바꾸기" onClick={() => setOpen(true)}>
            바꾸기
          </Button>
        ) : null
      }
    >
      {apart ? <span className="block text-[13px] text-warn-text">앱 목록에 보이는 조건과 로그인할 때의 조건이 서로 달라요.</span> : null}
      <AppPolicyDialog app={open ? app : null} onClose={() => setOpen(false)} />
    </BasicRow>
  )
}

function AddressRow({ app, editable, onChanged }: { app: BasicsApp; editable: boolean; onChanged: () => Promise<unknown> }) {
  const label = ADDRESS_LABELS[app.protocol] ?? ADDRESS_LABELS.bookmark!
  // Null while it is only shown.
  const [draft, setDraft] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: (launchUrl: string | null) => apiFetch(`/api/admin/applications/${app.slug}`, { method: 'PATCH', body: JSON.stringify({ launchUrl }) }),
    onSuccess: async () => {
      await onChanged()
      setDraft(null)
      toast.success('주소를 바꿨어요.')
    },
    onError: (cause: unknown) => setFailure(korean(cause, '저장하지 못했어요. 주소를 확인해 주세요.')),
  })
  const changed = draft !== null && draft.trim() !== (app.launchUrl ?? '')
  const empty = app.protocol === 'saml' ? '비워 둠 (WorkPass가 로그인을 시작해요)' : '없음 (앱 목록에서 눌러도 열리지 않아요)'

  function submit(event: FormEvent) {
    event.preventDefault()
    if (draft === null || !changed) return
    const problem = addressProblem(app, draft)
    setFailure(problem)
    if (!problem) save.mutate(draft.trim() || null)
  }

  return (
    <BasicRow
      title={label}
      value={draft === null ? (app.launchUrl ?? empty) : null}
      action={
        editable && draft === null ? (
          <Button
            variant="outline"
            size="sm"
            className="max-sm:min-h-10"
            aria-label={`${label} 바꾸기`}
            onClick={() => {
              setDraft(app.launchUrl ?? '')
              setFailure(null)
            }}
          >
            바꾸기
          </Button>
        ) : null
      }
    >
      {draft === null ? null : (
        <form onSubmit={submit} noValidate className="flex flex-wrap items-center gap-2">
          <Input
            type="url"
            aria-label={label}
            aria-invalid={Boolean(failure)}
            autoComplete="off"
            spellCheck={false}
            autoFocus
            placeholder="https://"
            className="min-w-0 flex-1 basis-56"
            value={draft}
            onChange={(event) => {
              setDraft(event.target.value)
              setFailure(null)
            }}
            onKeyDown={(event) => event.key === 'Escape' && !save.isPending && setDraft(null)}
          />
          <Button type="submit" size="sm" className="max-sm:min-h-10" disabled={!changed || save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
          <Button type="button" variant="ghost" size="sm" className="max-sm:min-h-10" disabled={save.isPending} onClick={() => setDraft(null)}>
            취소
          </Button>
          <div aria-live="polite" className="w-full">
            {failure ? <FieldError>{failure}</FieldError> : null}
          </div>
        </form>
      )}
    </BasicRow>
  )
}
