import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CheckIcon, ChevronDownIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { SignOutOthers } from '@/features/security/devices'
import { devicesQuery } from '@/features/security/lists'
import { methodOf } from '@/features/security/method-state'
import { usePasskeys } from '@/features/security/passkey-query'
import { LinkRow, Rows } from '@/features/security/row'
import type { MethodView } from '@/features/security/views'
import { apiFetch } from '@/lib/api'
import { formatDay, formatWhen } from '@/lib/format'
import { myProfileQuery, securityStateQuery } from '@/lib/me'
import { enrollmentQuery } from '@/lib/mfa'
import { pushDevicesQuery } from '@/lib/push-device'
import type { ActivityEvent } from './activity'
import { activityDetailQuery } from './activity-detail-query'
import type { ActivitySearch } from './activity-period'
import { ChangePasswordDialog } from './change-password-dialog'
import { addedKind, appLeft, hasSteps, heldMethods, passwordChanged, readMine, reportSteps, sessionsLeft, stillThere, writeMine, type ConnectedApp, type Facts, type Held, type StepId } from './report-steps'
import { useConnectedApps } from './use-connected-apps'

const KIND = { passkey: '패스키', hotp: '보안 토큰', push: '승인 기기' } as const

/** `event` is null when the report names nothing the list knows. `back` is the address of this page. */
type Report = { event: ActivityEvent | null; since: string; back: ActivitySearch }

/** What to do after a report, until all of it is done. */
export function NextSteps(report: Report) {
  if (report.event && !hasSteps(report.event)) {
    return <p className="text-[13px] text-pretty break-keep text-ink-2">관리자가 한 일이라 비밀번호는 바꾸지 않아도 돼요. 급하면 관리자에게 직접 연락하세요.</p>
  }
  return <Steps {...report} />
}

function useFacts({ event, since, back }: Report) {
  const state = useQuery(securityStateQuery)
  const devices = useQuery(devicesQuery)
  const enrollment = useQuery(enrollmentQuery)
  const push = useQuery(pushDevicesQuery)
  const passkeys = usePasskeys()
  const connected = useConnectedApps()
  const detail = useQuery({ ...activityDetailQuery(event?.id ?? ''), enabled: Boolean(event?.login) })
  const report = back.id ?? since
  const [mine, setMine] = useState(() => readMine(report))

  const view = enrollment.data
  const facts: Facts = {
    since,
    passwordChangedAt: state.data?.passwordChangedAt,
    sessions: devices.data?.sessions ?? null,
    held: view && push.data && (passkeys.off || passkeys.list) ? heldMethods({ passkeys: passkeys.list ?? [], view, devices: push.data.devices }) : null,
    mine,
    apps: connected.data ? connected.apps : null,
    secondFactor: view ? { on: view.enabled, possible: Boolean(addable(view)) } : null,
    method: detail.data?.method,
  }
  const unread = [state, devices, enrollment, push, connected].filter((query) => query.error && !query.data)
  return {
    facts,
    pending: [state, devices, enrollment, push, connected].some((query) => query.isPending) || passkeys.loading || detail.isLoading,
    failed: unread.length > 0 || passkeys.failed,
    fetching: unread.some((query) => query.isFetching) || passkeys.fetching,
    retry: () => {
      for (const query of unread) void query.refetch()
      if (passkeys.failed) void passkeys.retry()
    },
    addable: view ? addable(view) : null,
    confirmMine: (ids: string[]) => {
      writeMine(report, ids)
      setMine(new Set(ids))
    },
  }
}

const addable = (view: Parameters<typeof methodOf>[0]) => (['totp', 'otp'] as const).find((key) => methodOf(view, key)?.state === 'available') ?? null

function Steps(report: Report) {
  const { event, since, back } = report
  const known = useFacts(report)
  const { facts } = known
  const steps = reportSteps(event, facts)
  const left = steps.filter((step) => !step.done)
  // The first one that is left, unless they opened a later one.
  const [picked, setPicked] = useState<StepId | null>(null)
  const current = known.pending ? null : (left.find((step) => step.id === picked) ?? left[0])?.id
  const list = useRef<HTMLDivElement>(null)
  const seen = useRef(current)

  // Once a step is done its button is gone: the keyboard goes on to the next one instead of the top of the page.
  useEffect(() => {
    const before = seen.current
    seen.current = current
    if (before === null || before === current) return
    const at = document.activeElement
    if (!at || at === document.body || list.current?.contains(at) || at.closest('[role=dialog], [role=alertdialog]')) list.current?.querySelector<HTMLElement>('[data-now]')?.focus()
  }, [current])

  if (known.pending) return <Skeleton className="h-44 rounded-lg" />

  return (
    <div ref={list} className="flex flex-col gap-3">
      {left.length ? (
        <>
          <div className="flex items-baseline justify-between gap-3">
            <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">다음 단계</h2>
            {steps.length > 1 ? (
              <span className="text-[13px] text-ink-2 tabular-nums">
                {steps.length}개 중 {steps.length - left.length}개 완료
              </span>
            ) : null}
          </div>
          {known.failed ? (
            <Alert variant="destructive">
              <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
                계정 상태를 다 불러오지 못했어요. 이미 한 단계도 남은 것으로 보일 수 있어요.
                <Button variant="outline" size="sm" disabled={known.fetching} onClick={known.retry}>
                  다시 불러오기
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          <ol className="flex flex-col">
            {steps.map((step, index) => (
              <StepRow key={step.id} number={index + 1} title={titleOf(step.id, event)} done={step.done ? doneText(step.id, facts) : null} now={step.id === current} onOpen={() => setPicked(step.id)}>
                {step.id === 'app' ? <AppStep left={event?.appName ? appLeft(event, facts) : null} back={back} /> : null}
                {step.id === 'added' && event ? <AddedStep left={facts.held ? stillThere(event, facts.held) : null} view={addedKind(event)!} back={back} /> : null}
                {step.id === 'password' ? <PasswordStep changed={event?.category === 'password_changed'} back={back} /> : null}
                {step.id === 'sessions' ? <SessionsStep left={sessionsLeft(facts)} /> : null}
                {step.id === 'methods' ? <MethodsStep held={facts.held} since={event?.at ?? since} back={back} onMine={known.confirmMine} /> : null}
                {step.id === 'second-factor' ? <GoTo view={known.addable ?? 'totp'} back={back} text="비밀번호가 알려져도 다른 사람이 로그인하지 못하게 해요." label="2차 인증 켜기" /> : null}
              </StepRow>
            ))}
          </ol>
        </>
      ) : (
        <p data-now="" tabIndex={-1} role="status" className="text-sm font-medium text-ink outline-none">
          필요한 단계를 모두 마쳤어요.
        </p>
      )}
    </div>
  )
}

function titleOf(id: StepId, event: ActivityEvent | null): string {
  const kind = addedKind(event)
  if (id === 'app') return `${event?.appName ?? '모르는'} 앱 연결 해제하기`
  if (id === 'added') return `추가된 ${kind ? KIND[kind] : '로그인 단계'} 삭제하기`
  return { password: '비밀번호 바꾸기', sessions: '다른 기기에서 로그아웃하기', methods: '로그인 단계 확인하기', 'second-factor': '2차 인증 켜기' }[id]
}

function doneText(id: StepId, facts: Facts): string {
  if (id === 'app') return '이 앱은 이제 내 계정에 연결되어 있지 않아요.'
  if (id === 'added') return '지금은 계정에 없어요.'
  if (id === 'password') return `${formatWhen(facts.passwordChangedAt)} 변경`
  if (id === 'sessions') return passwordChanged(facts) ? '비밀번호를 바꾸기 전의 로그인은 모두 끝났어요.' : '남아 있는 다른 로그인이 없어요.'
  if (id === 'methods') return facts.held?.length ? '모두 내 것이라고 답했어요.' : '등록된 것이 없어요.'
  return '켜져 있어요.'
}

/** The current step is open, a later one opens when pressed, a done one only says so. */
function StepRow({ number, title, done, now, onOpen, children }: { number: number; title: string; done: string | null; now: boolean; onOpen: () => void; children: ReactNode }) {
  return (
    <li aria-current={now ? 'step' : undefined} className="flex gap-3 py-1">
      <span
        aria-hidden="true"
        className={cn(
          'mt-2 flex size-6 shrink-0 items-center justify-center rounded-full text-xs font-medium tabular-nums',
          done ? 'bg-ok-soft text-ok-text' : now ? 'bg-primary text-primary-foreground' : 'border text-ink-2',
        )}
      >
        {done ? <CheckIcon className="size-3.5" /> : number}
      </span>
      {done ? (
        <div className="flex min-w-0 flex-1 flex-col justify-center py-2">
          <span className="text-sm leading-6 text-ink-2">
            {title}
            <span className="sr-only">, 완료</span>
          </span>
          <span className="text-[13px] break-keep text-ink-2">{done}</span>
        </div>
      ) : now ? (
        <div className="flex min-w-0 flex-1 flex-col gap-3 py-2">
          <h3 data-now="" tabIndex={-1} className="text-sm leading-6 font-semibold break-keep text-ink outline-none">
            {title}
          </h3>
          {children}
        </div>
      ) : (
        <button
          type="button"
          aria-expanded={false}
          className="-mx-2 flex min-h-10 min-w-0 flex-1 items-center justify-between gap-3 rounded-md px-2 text-left text-sm break-keep text-ink-2 outline-none hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color)"
          onClick={onOpen}
        >
          {title}
          <ChevronDownIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
        </button>
      )}
    </li>
  )
}

const Note = ({ children }: { children: ReactNode }) => <p className="-mt-2 text-[13px] text-pretty break-keep text-ink-2">{children}</p>

/** The page of a method; its way back leads here again. */
const pageOf = (view: MethodView | 'apps', back: ActivitySearch) => ({ view, report: back })

function GoTo({ view, back, text, label }: { view: MethodView | 'apps'; back: ActivitySearch; text: string; label: string }) {
  return (
    <>
      <Note>{text}</Note>
      <Button className="self-start" asChild>
        <Link to="/security" search={pageOf(view, back) as never}>
          {label}
        </Link>
      </Button>
    </>
  )
}

function AppStep({ left, back }: { left: ConnectedApp | null; back: ActivitySearch }) {
  const queryClient = useQueryClient()
  const [asking, setAsking] = useState(false)
  const disconnect = useMutation({
    mutationFn: (app: ConnectedApp) => apiFetch(`/api/me/connected-apps/${encodeURIComponent(app.clientId)}`, { method: 'DELETE' }),
    // The step itself says that it is done.
    onSuccess: async () => {
      setAsking(false)
      await queryClient.invalidateQueries({ queryKey: ['me', 'connected-apps'] })
    },
    onError: () => {
      toast.error('연결을 해제하지 못했어요.')
      setAsking(false)
    },
  })
  if (!left) return <GoTo view="apps" back={back} text="모르는 앱이 있으면 열어서 연결을 해제하세요." label="연결된 앱 보기" />
  return (
    <>
      <Note>해제하면 이 앱이 받아 둔 접근 권한이 지워져요.</Note>
      <Button className="self-start" disabled={disconnect.isPending} onClick={() => setAsking(true)}>
        연결 해제
      </Button>
      <ConfirmDialog
        open={asking}
        title={`${left.applicationName} 연결을 해제할까요?`}
        description="이 앱이 받아 둔 접근 권한과 내 허용 기록이 지워져요. 다시 쓰려면 앱을 열 때 새로 허용해야 해요."
        confirmLabel="연결 해제"
        pending={disconnect.isPending}
        onConfirm={() => disconnect.mutate(left)}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

function AddedStep({ left, view, back }: { left: Held[] | null; view: keyof typeof KIND; back: ActivitySearch }) {
  const names = left?.map((item) => `‘${item.name}’`).join(', ')
  return <GoTo view={view} back={back} text={`${names ? `${names} ` : ''}${KIND[view]}${view === 'hotp' ? '이' : '가'} 아직 계정에 있어요. 다른 사람이 이걸로 들어올 수 있어요.`} label={`${KIND[view]} 보기`} />
}

function PasswordStep({ changed, back }: { changed: boolean; back: ActivitySearch }) {
  const queryClient = useQueryClient()
  const profile = useQuery(myProfileQuery)
  const [changing, setChanging] = useState(false)
  const text = `바꾸면 다른 기기에서도 모두 로그아웃돼요.${changed ? ' 지금 비밀번호를 모르면 관리자에게 재설정을 부탁하세요.' : ''}`
  if (!profile.data) return <GoTo view="password" back={back} text={text} label="비밀번호 바꾸기" />
  return (
    <>
      <Note>{text}</Note>
      <Button className="self-start" onClick={() => setChanging(true)}>
        비밀번호 바꾸기
      </Button>
      <ChangePasswordDialog
        key={`pw-${changing}`}
        open={changing}
        onOpenChange={(open) => {
          setChanging(open)
          // The dialog reads the account again; the sign-ins a new password ended are not part of that.
          if (!open) void queryClient.invalidateQueries({ queryKey: devicesQuery.queryKey })
        }}
        email={profile.data.email}
      />
    </>
  )
}

function SessionsStep({ left }: { left: number | null }) {
  // The list stops at the server's bound; past it, only the count of the rest is known.
  const more = useQuery(devicesQuery).data?.more === true
  if (left === null) return <Note>로그인된 기기를 불러오지 못했어요.</Note>
  return (
    <>
      <Note>
        이 기기 말고 로그인이 {left}개{more ? ' 이상' : ''} 남아 있어요.
      </Note>
      <div>
        <SignOutOthers count={left} more={more} variant="default" />
      </div>
    </>
  )
}

function MethodsStep({ held, since, back, onMine }: { held: readonly Held[] | null; since: string; back: ActivitySearch; onMine: (ids: string[]) => void }) {
  if (!held) return <Note>등록된 로그인 단계를 불러오지 못했어요.</Note>
  return (
    <>
      <Note>모르는 것이 있으면 열어서 삭제하세요.</Note>
      <Rows>
        {held.map((item) => (
          <LinkRow
            key={item.id}
            title={item.name}
            hint={
              item.view in KIND ? (
                <>
                  {KIND[item.view as keyof typeof KIND]}
                  {item.addedAt ? ` · ${formatDay(item.addedAt)} 등록` : ''}
                  {item.addedAt && Date.parse(item.addedAt) >= Date.parse(since) ? <span className="text-warn-text"> · 신고한 활동 뒤에 등록</span> : null}
                </>
              ) : null
            }
            search={pageOf(item.view, back) as never}
          />
        ))}
      </Rows>
      <Button className="self-start" onClick={() => onMine(held.map((item) => item.id))}>
        모두 내 것이에요
      </Button>
    </>
  )
}
