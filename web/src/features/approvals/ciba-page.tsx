import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { CircleCheckIcon, CircleSlashIcon, CircleXIcon, ClockIcon, InboxIcon, MonitorSmartphoneIcon, type LucideIcon } from 'lucide-react'
import { cn } from 'cn'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { throughCheck } from '@/lib/app-opening'
import { sentLine, type Delivery } from '@/lib/deliveries'
import { formatTime } from '@/lib/format'
import type { OpenPath } from '@/lib/open-in-browser'
import { clockText } from '@/lib/push-challenge'
import { pushDevicesQuery } from '@/lib/push-device'
import { stepUpQuery } from '@/lib/queries'
import {
  approval, askedBy, cibaSearch, ENDED, endedBy, failedBy, fetchPending, resendCiba, roughlyLeft, secondsLeft, sendDecision, TROUBLE,
  type CibaRequest, type Ended, type Trouble,
} from './ciba'
import { ApprovalShell } from './approval-shell'
import { useApprovalHere } from './here'
import { ScopeList } from './scope-list'
import { WhereToApprove, type Here } from './where-to-approve'

const pendingQuery = {
  queryKey: ['ciba', 'pending'],
  queryFn: fetchPending,
  refetchInterval: 10_000,
  retry: false,
}

/**
 * Sign-ins an app asked for, approved on an approval device (a phone or tablet) by tapping the number the app shows,
 * of three. Any browser of the person may turn one down. `?request=` (a notice) is about that one alone; without it
 * every waiting request is here.
 */
export function CibaPage() {
  const { request } = cibaSearch(useSearch({ strict: false }))
  // Another request in the same tab is another page: nothing typed or answered goes along.
  return <Requests key={request ?? 'all'} only={request ?? null} path="ciba" />
}

/**
 * The requests of an app, and on /a the sign-ins waiting as well (`signIns`). Where this browser cannot approve,
 * one box above them says where it can (where-to-approve.tsx).
 */
export function Requests({ only, path, title = '로그인 승인', signIns }: {
  only: string | null
  path: OpenPath
  title?: string
  /** Sign-in requests drawn by the page (/a): how many are open, and whether they are known yet. */
  signIns?: { node: ReactNode; open: number; loaded: boolean }
}) {
  const pending = useQuery(pendingQuery)
  const here = useApprovalHere(path)
  // A list from an earlier visit does not know the request someone comes with now.
  const waiting = pending.isFetchedAfterMount ? pending.data?.requests : undefined
  /** Every request seen here, in the order it came: one that was answered or ran out stays, with how it ended. */
  const [seen, setSeen] = useState<CibaRequest[]>([])
  const [ended, setEnded] = useState<Record<string, Ended>>({})

  const fresh = waiting?.filter((request) => (!only || request.id === only) && !seen.some(({ id }) => id === request.id)) ?? []
  if (fresh.length) setSeen([...seen, ...fresh])

  const off = pending.error instanceof ApiError && pending.error.status === 404
  const apps = seen.filter(({ id }) => !ended[id]).length
  const open = apps + (signIns?.open ?? 0)
  const others = only ? (waiting?.filter(({ id }) => id !== only && !ended[id]).length ?? 0) : 0
  const loaded = (pending.isFetchedAfterMount || off) && (signIns?.loaded ?? true)
  const latest = (id: string) => waiting?.find((request) => request.id === id)

  return (
    <ApprovalShell
      title={title}
      description={open > 1 && here.state === 'here' ? '요청마다 숫자가 달라요. 앱 이름과 요청 시각을 보고 고르세요.' : undefined}
      leave={open === 0 && loaded}
    >
      {/* Always there, so that a request that comes or runs out while the page is open is heard. */}
      <p role="status" className="sr-only">
        {open ? `기다리는 요청 ${open}개` : seen.some(({ id }) => ended[id] === 'gone') ? ENDED.gone.title : ''}
      </p>
      {open > 0 ? <WhereToApprove here={here} path={path} /> : null}
      {signIns?.node}
      {seen.length ? (
        seen.map((request) => (
          <Request
            key={request.id}
            request={request}
            deliveries={latest(request.id)?.deliveries ?? request.deliveries ?? []}
            here={here}
            alone={only !== null || seen.length + (signIns?.open ?? 0) === 1}
            twin={seen.some(({ id, clientName }) => id !== request.id && clientName === request.clientName)}
            listed={waiting?.some(({ id }) => id === request.id) ?? true}
            ended={ended[request.id] ?? null}
            onEnd={(how) => setEnded((current) => ({ ...current, [request.id]: how }))}
          />
        ))
      ) : signIns?.open ? null : !loaded ? (
        <div role="status" aria-label="요청을 불러오는 중">
          <Skeleton className="h-72 w-full rounded-lg" />
        </div>
      ) : off && !signIns ? (
        <Alert role="status">
          <AlertDescription>이 기능은 사용하지 않도록 설정되어 있어요.</AlertDescription>
        </Alert>
      ) : !waiting && !off ? (
        <Alert variant="destructive">
          <AlertTitle>요청을 불러오지 못했어요</AlertTitle>
          <AlertDescription>
            <p>연결을 확인하고 다시 시도하세요.</p>
            <Button variant="outline" size="lg" disabled={pending.isFetching} onClick={() => void pending.refetch()}>
              다시 시도
            </Button>
          </AlertDescription>
        </Alert>
      ) : only ? (
        <Result how="gone" />
      ) : (
        <Empty>
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <InboxIcon />
            </EmptyMedia>
            <EmptyTitle>승인을 기다리는 요청이 없어요</EmptyTitle>
            <EmptyDescription>로그인하거나 앱에서 로그인을 시작하면 여기에 나타나요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      )}
      {others ? (
        <Button variant="ghost" size="lg" className="w-fit self-center text-ink-2" asChild>
          <Link to="/ciba" search={{}}>
            기다리는 다른 요청 {others}개 보기
          </Link>
        </Button>
      ) : null}
    </ApprovalShell>
  )
}

/**
 * On a computer: where the request went and how, with a way to send it again. The same limits apply as the first
 * time, so a text goes out at most once a minute; the answer says honestly what went out.
 */
export function SentTo({ deliveries, resend }: { deliveries: Delivery[]; resend: () => Promise<{ deliveries: Delivery[] }> }) {
  const [list, setList] = useState<Delivery[] | null>(null)
  const again = useMutation({
    mutationFn: resend,
    onSuccess: (answer) => {
      setList(answer.deliveries)
      if (answer.deliveries.some((item) => item.via.some((via) => via !== 'open'))) toast.success('다시 보냈어요.')
      else toast.warning('지금은 보낼 수 없었어요.', { description: '요청을 너무 자주 보냈어요. 잠시 뒤 다시 시도하거나 그 기기에서 WorkPass를 여세요.' })
    },
    onError: (cause) => toast.error(cause instanceof ApiError && cause.status === 409 ? '이미 끝난 요청이에요.' : '다시 보내지 못했어요. 잠시 뒤 다시 시도하세요.'),
  })
  const shown = list ?? deliveries
  // Nothing goes out to a device without a text or notification: the box above already says to open WorkPass there.
  if (!shown.some((item) => item.missed?.length || item.via.some((via) => via !== 'open'))) return null
  return (
    <div className="flex flex-col gap-2.5">
      <ul className="flex flex-col gap-1 text-center text-sm text-balance break-keep text-ink-2">
        {shown.map((delivery, index) => (
          <li key={index} className="wrap-anywhere">{sentLine(delivery)}</li>
        ))}
      </ul>
      <Button type="button" variant="outline" size="lg" className="w-full" disabled={again.isPending} onClick={() => again.mutate()}>
        {again.isPending ? <Spinner data-icon="inline-start" /> : null}
        다시 보내기
      </Button>
    </div>
  )
}

function Request({ request, deliveries, here, alone, twin, listed, ended, onEnd }: {
  request: CibaRequest
  deliveries: Delivery[]
  here: Here
  /** The only one on the page: its buttons need not say which app they are for. */
  alone: boolean
  /** The same app asks more than once: the seconds tell the requests apart. */
  twin: boolean
  /** Still in the server's list, which alone decides whether it is open. */
  listed: boolean
  ended: Ended | null
  onEnd: (how: Ended) => void
}) {
  const queryClient = useQueryClient()
  const id = useId()
  const card = useRef<HTMLElement>(null)
  /** Whether the result takes the focus: after an answer given here, or when the button that had it goes away. */
  const [follow, setFollow] = useState(false)
  const [trouble, setTrouble] = useState<Trouble | null>(null)
  const left = useSecondsLeft(request, ended === null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: pendingQuery.queryKey })
  const decide = useMutation({
    mutationFn: async (choice: Choice) =>
      throughCheck(sendDecision(request.id, choice.number === null ? { decision: 'deny' } : await approval(request.id, choice.number, choice.deviceId))),
    onMutate: () => {
      setTrouble(null)
      setFollow(true)
    },
    onSuccess: (answer) => onEnd(endedBy(answer)),
    onError: (error) => {
      const failed = failedBy(error)
      if ('ended' in failed) return onEnd(failed.ended)
      setTrouble(failed.trouble)
      // The server opens the check that is owed; the shell shows it above the page.
      if (failed.trouble === 'mfa') void queryClient.invalidateQueries({ queryKey: stepUpQuery.queryKey })
      // The device may have been removed since the page asked: what this browser can do is asked again.
      if (failed.trouble === 'device') void queryClient.invalidateQueries({ queryKey: pushDevicesQuery.queryKey })
    },
    onSettled: refresh,
  })

  // Its own answer is on the way and will say more than the list can.
  const over = !decide.isPending && !listed && !ended
  useEffect(() => {
    if (!over) return
    if (card.current?.contains(document.activeElement)) setFollow(true)
    onEnd('gone')
  }, [over, onEnd])
  // Its time is up: the server is asked at once, not with the next round.
  useEffect(() => {
    if (left === 0) void queryClient.invalidateQueries({ queryKey: pendingQuery.queryKey })
  }, [left, queryClient])

  if (ended) return <Result how={ended} app={request.clientName} follow={follow} />

  // Not `disabled`: that would drop the focus, and a failed answer is tried again from the same button.
  const busy = { 'aria-disabled': decide.isPending || undefined, className: 'aria-disabled:opacity-60' }
  const pressed = decide.isPending ? decide.variables.number : undefined
  const deny = (
    <Button type="button" variant="outline" size="lg" {...busy} className={cn(busy.className, 'w-full')} aria-label={alone ? undefined : `${request.clientName} 거절하기`}
      onClick={() => decide.isPending || decide.mutate({ number: null })}>
      {pressed === null ? <Spinner data-icon="inline-start" /> : null}
      거절하기
    </Button>
  )
  const troubleNote = trouble ? (
    <Alert variant={trouble === 'number' ? 'destructive' : 'warning'}>
      <AlertTitle>{TROUBLE[trouble].title}</AlertTitle>
      <AlertDescription>
        <p>{TROUBLE[trouble].text}</p>
        {trouble === 'mfa' ? (
          <Button variant="outline" size="lg" className="mt-1 no-underline!" asChild>
            <Link to="/security">보안으로 가기</Link>
          </Button>
        ) : null}
      </AlertDescription>
    </Alert>
  ) : null
  const approves = here.state === 'here' && request.numbers.length > 0

  return (
    <article ref={card} aria-labelledby={`${id}-title`} className="flex flex-col gap-5 not-first-of-type:border-t not-first-of-type:pt-5">
      <div className="flex flex-col gap-1 text-center break-keep">
        <h2 id={`${id}-title`} className="text-lg leading-snug font-semibold tracking-[-0.01em] text-pretty wrap-anywhere text-ink">
          {askedBy(request.clientName)}
        </h2>
        <p className="text-[13px] text-ink-2">
          {twin ? toTheSecond.format(request.createdAt) : formatTime(request.createdAt)} 요청 ·{' '}
          {left === null ? (
            '5분 동안 열려 있어요'
          ) : (
            <>
              <span aria-hidden="true" className="tabular-nums">{clockText(left)} 남음</span>
              <span className="sr-only">{roughlyLeft(left)}</span>
            </>
          )}
        </p>
      </div>

      {request.bindingMessage ? (
        <figure className="flex flex-col gap-1.5">
          <figcaption className="text-[13px] text-ink-2">앱이 직접 쓴 메시지</figcaption>
          <blockquote dir="auto" className="rounded-md bg-tint px-3.5 py-2.5 text-sm wrap-anywhere text-ink">
            {request.bindingMessage}
          </blockquote>
        </figure>
      ) : null}

      {here.state === 'checking' ? (
        <div role="status" aria-label="이 기기로 승인할 수 있는지 확인하는 중" className="flex flex-col gap-3">
          <Skeleton className="h-16 w-full rounded-lg" />
          <Skeleton className="h-10 w-full rounded-lg" />
        </div>
      ) : approves ? (
        <div className="flex flex-col gap-5">
          <p id={`${id}-warning`} className="text-center text-sm text-balance break-keep text-ink">
            지금 로그인하는 화면에서 직접 본 숫자만 누르고, 내가 시작하지 않았다면 거절하세요.
          </p>
          <div role="group" aria-labelledby={`${id}-numbers`} aria-describedby={`${id}-once`} className="flex flex-col items-center gap-3 text-center">
            <p id={`${id}-numbers`} className="text-sm font-medium text-ink">앱 화면에 보이는 숫자를 누르세요</p>
            <div className="grid w-full grid-cols-3 gap-3">
              {request.numbers.map((number) => (
                <Button
                  key={number}
                  type="button"
                  variant="outline"
                  {...busy}
                  className={cn(busy.className, 'h-16 text-2xl font-semibold tabular-nums')}
                  aria-label={alone ? `숫자 ${number}` : `${request.clientName} 숫자 ${number}`}
                  onClick={() => decide.isPending || (here.state === 'here' && decide.mutate({ number, deviceId: here.deviceId }))}
                >
                  {pressed === number ? <Spinner data-icon="inline-start" /> : null}
                  {number}
                </Button>
              ))}
            </div>
            <p id={`${id}-once`} className="text-[13px] text-balance break-keep text-ink-2">
              한 번만 고를 수 있어요. 다른 숫자를 누르면 요청이 끝나요.
            </p>
          </div>
          {troubleNote}
          {deny}
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {here.state === 'here' ? (
            // An approval device, and a request stored before the numbers: it can only be turned down.
            <div className="flex flex-col items-center gap-2 rounded-lg bg-tint px-4 py-5 text-center break-keep">
              <MonitorSmartphoneIcon aria-hidden="true" className="size-[22px] text-ink-2" />
              <p className="text-md font-semibold text-ink">이 요청은 승인할 수 없어요</p>
              <p className="text-sm text-ink-2">앱에서 로그인을 다시 시작하세요. 거절은 할 수 있어요.</p>
            </div>
          ) : here.state === 'elsewhere' && here.computer ? (
            <SentTo deliveries={deliveries} resend={() => resendCiba(request.id)} />
          ) : null}
          {troubleNote}
          <p className="text-center text-sm text-balance break-keep text-ink">내가 시작하지 않았다면 여기서 거절하세요.</p>
          {deny}
        </div>
      )}

      {approves ? (
        <section aria-labelledby={`${id}-scopes`} className="flex flex-col gap-3 border-t pt-5 wrap-anywhere">
          <h3 id={`${id}-scopes`} className="text-[13px] font-medium text-ink-2">
            요청하는 권한
          </h3>
          <ScopeList scopes={request.scopes} />
        </section>
      ) : null}
    </article>
  )
}

/** A number tapped on this approval device, or `null` to turn the request down. */
type Choice = { number: string; deviceId: string } | { number: null }

const toTheSecond = new Intl.DateTimeFormat('ko-KR', { timeStyle: 'medium' })

const LOOK: Record<Ended, { icon: LucideIcon; tone: string }> = {
  approved: { icon: CircleCheckIcon, tone: 'text-ok-text' },
  denied: { icon: CircleSlashIcon, tone: 'text-ink-3' },
  wrong_number: { icon: CircleXIcon, tone: 'text-danger-text' },
  gone: { icon: ClockIcon, tone: 'text-ink-3' },
}

/** How it ended, in the place of the request, for as long as the page is open. */
export function Result({ how, app, follow = false }: { how: Ended; app?: string; follow?: boolean }) {
  const id = useId()
  const { icon: Icon, tone } = LOOK[how]
  const { title, text } = ENDED[how]
  const box = useRef<HTMLDivElement>(null)
  // The field or button that had the focus is gone; someone busy with another request keeps theirs.
  useEffect(() => {
    const active = document.activeElement
    if (follow && (!active || active === document.body)) box.current?.focus()
  }, [follow])
  return (
    <div ref={box} tabIndex={-1} role="group" aria-labelledby={`${id}-title`} aria-describedby={`${id}-text`} className="flex flex-col items-center gap-3 py-4 text-center break-keep outline-none">
      <Icon aria-hidden="true" className={cn('size-[22px]', tone)} />
      <div className="flex max-w-sm flex-col gap-1">
        {app ? <p className="text-[13px] wrap-anywhere text-ink-2">{app}</p> : null}
        <h2 id={`${id}-title`} className="text-md font-semibold tracking-[-0.01em] text-pretty text-ink">{title}</h2>
        <p id={`${id}-text`} className="text-sm text-pretty text-ink-2">{text}</p>
      </div>
      {how === 'denied' ? (
        <Button variant="outline" size="lg" asChild>
          <Link to="/activity">최근 보안 활동 보기</Link>
        </Button>
      ) : null}
    </div>
  )
}

function useSecondsLeft(request: CibaRequest, running: boolean): number | null {
  const [since] = useState(() => Date.now())
  const [now, setNow] = useState(since)
  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [running])
  return secondsLeft(request, since, now)
}
