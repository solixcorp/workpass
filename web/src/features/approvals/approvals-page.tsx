import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { CircleCheckIcon, CircleSlashIcon, CircleXIcon, ClockIcon, InboxIcon, type LucideIcon } from 'lucide-react'
import { cn } from 'cn'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { Flagged } from '@/components/country-flag'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { formatTime } from '@/lib/format'
import type { OpenPath } from '@/lib/open-in-browser'
import { clockText, lifetimeOf } from '@/lib/push-challenge'
import { answerRequest, denyRequest, MissingKey, pushDevicesQuery, pushRequestsQuery, resendRequest, type PushRequest } from '@/lib/push-device'
import { stepUpQuery } from '@/lib/queries'
import { shortPlace } from '@/features/security/sessions'
import { AppRequest, Result, SentTo } from './app-request'
import { ApprovalShell } from './approval-shell'
import { cibaSearch, ENDED, type Ended } from './ciba'
import { useApprovalHere } from './here'
import { RequestFacts } from './request-facts'
import { noteOpened, useWaiting, type Waiting } from './waiting'
import { WhereToApprove, type Here } from './where-to-approve'

/**
 * `/a`, where a notification or a text leads and where WorkPass opens by itself on an approval device: the one
 * request waiting for this person's answer, a sign-in or an app's. On a phone or tablet that holds a key it is
 * answered here; anywhere else the page says where (where-to-approve.tsx) and can still turn it down.
 */
export function ApprovalsPage() {
  return <Approval only={null} path="approvals" />
}

/** `/ciba`: the same, and with `?request=` (a notice) about that one alone. */
export function CibaPage() {
  const { request } = cibaSearch(useSearch({ strict: false }))
  // Another request in the same tab is another page: nothing answered goes along.
  return <Approval key={request ?? 'any'} only={request ?? null} path="ciba" />
}

/** Long enough for a tap already on its way to the request that was here to miss the new one. */
const SETTLE = 1_000

function Approval({ only, path }: { only: string | null; path: OpenPath }) {
  const { waiting: newest, loaded, failed, fetching, refetch } = useWaiting()
  const here = useApprovalHere(path)
  /** The request on the page. Answered or run out, it stays with how it ended until another comes. */
  const [shown, setShown] = useState<Waiting | null>(null)
  const [ended, setEnded] = useState<SignInEnd | Ended | null>(null)
  const [replaced, setReplaced] = useState<string | null>(null)
  const [held, setHeld] = useState(false)
  const next = newest && (!only || newest.id === only) ? newest : null
  if (next && next.id !== shown?.id && (!shown || next.at >= shown.at)) {
    const instead = shown !== null && !ended
    setReplaced(instead ? next.id : null)
    setHeld(instead)
    setShown(next)
    setEnded(null)
  }
  const id = shown?.id
  useEffect(() => {
    if (id) noteOpened(id)
  }, [id])
  useEffect(() => {
    if (!replaced) return
    const timer = setTimeout(() => setHeld(false), SETTLE)
    return () => clearTimeout(timer)
  }, [replaced])

  const open = shown !== null && !ended
  const where = <WhereToApprove here={here} path={path} />
  const listed = !loaded || failed || next?.id === shown?.id
  const other = only && newest && newest.id !== only ? newest : null
  return (
    <ApprovalShell title="로그인 승인 요청" leave={!open && loaded && !other}>
      {/* Always there, so that a request that comes or runs out while the page is open is heard. */}
      <p role="status" className="sr-only">
        {open ? '승인을 기다리는 요청이 있어요.' : ended === 'gone' ? ENDED.gone.title : ''}
      </p>
      {open && replaced === shown.id ? (
        <p className="text-center text-sm text-balance break-keep text-ink">새 요청이 와서 이전 요청은 끝났어요. 아래 내용을 다시 확인하세요.</p>
      ) : null}
      {shown?.kind === 'sign-in' ? (
        <SignIn key={shown.id} request={next?.kind === 'sign-in' && next.id === shown.id ? next.request : shown.request} listed={listed} held={held}
          here={here} where={where} ended={ended as SignInEnd | null} onEnd={setEnded} />
      ) : shown ? (
        <AppRequest key={shown.id} request={next?.kind === 'app' && next.id === shown.id ? next.request : shown.request} listed={listed} held={held}
          here={here} where={where} ended={ended as Ended | null} onEnd={setEnded} />
      ) : !loaded ? (
        <div role="status" aria-label="요청을 불러오는 중">
          <Skeleton className="h-72 w-full rounded-lg" />
        </div>
      ) : failed ? (
        <Alert variant="destructive">
          <AlertTitle>요청을 불러오지 못했어요</AlertTitle>
          <AlertDescription>
            <p>연결을 확인하고 다시 시도하세요.</p>
            <Button variant="outline" size="lg" disabled={fetching} onClick={refetch}>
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
      {!open && other ? (
        <Button size="lg" className="w-full" asChild>
          <Link to="/a">지금 기다리는 요청 보기</Link>
        </Button>
      ) : null}
    </ApprovalShell>
  )
}

type SignInEnd = 'approved' | 'denied' | 'wrong_number' | 'gone'

const SIGN_IN_ENDED: Record<SignInEnd, { icon: LucideIcon; tone: string; title: string; text: string }> = {
  approved: { icon: CircleCheckIcon, tone: 'text-ok-text', title: '로그인을 승인했어요', text: '로그인하던 화면이 저절로 이어져요.' },
  denied: { icon: CircleSlashIcon, tone: 'text-ink-3', title: '요청을 거절했어요', text: '직접 로그인하던 게 아니라면 누군가 내 비밀번호를 알고 있어요. 비밀번호를 바로 바꾸세요.' },
  wrong_number: { icon: CircleXIcon, tone: 'text-danger-text', title: '숫자가 달라서 거절됐어요', text: '직접 로그인하던 중이라면 로그인하는 화면에서 새 요청을 보내세요.' },
  gone: { icon: ClockIcon, tone: 'text-ink-3', title: '이미 답했거나 시간이 지난 요청이에요', text: '아직 로그인하지 못했다면 로그인하는 화면에서 새 요청을 보내세요.' },
}

function answerError(cause: unknown): string {
  if (cause instanceof MissingKey) return '이 기기의 승인 키가 없어졌어요. 보안에서 이 기기를 다시 등록하세요.'
  if (cause instanceof ApiError && cause.status === 403 && /[가-힣]/.test(cause.message)) return cause.message
  if (cause instanceof ApiError && (cause.status === 403 || cause.status === 404)) return '이 기기로는 답할 수 없어요. 보안에서 이 기기를 다시 등록하세요.'
  return '답을 보내지 못했어요. 연결을 확인하고 다시 시도하세요.'
}

/** A sign-in waiting for a number, with where it comes from: device, place and time, as far as they are known. */
function SignIn({ request, listed, held, here, where, ended, onEnd }: {
  request: PushRequest
  listed: boolean
  /** It just took the place of another: a tap meant for that one does not count. */
  held: boolean
  here: Here
  /** Where it can be approved, when it is not here. */
  where: ReactNode
  ended: SignInEnd | null
  onEnd: (how: SignInEnd) => void
}) {
  const queryClient = useQueryClient()
  const id = useId()
  const { data: stepUp } = useQuery(stepUpQuery)
  const [problem, setProblem] = useState<string | null>(null)
  const left = useSecondsLeft(request.expiresAt, ended === null)
  const answer = useMutation({
    mutationFn: (number: number | null) =>
      here.state === 'here' ? answerRequest(here.deviceId, request, number) : number === null ? denyRequest(request.id) : Promise.reject(new MissingKey('No key')),
    onMutate: () => setProblem(null),
    onSuccess: (status, number) => onEnd(status === 'approved' ? 'approved' : number === null ? 'denied' : 'wrong_number'),
    onError: (cause) => {
      if (cause instanceof ApiError && cause.status === 409) return onEnd('gone')
      setProblem(answerError(cause))
      void queryClient.invalidateQueries({ queryKey: pushDevicesQuery.queryKey })
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: pushRequestsQuery.queryKey }),
  })
  const over = !answer.isPending && !listed && !ended
  useEffect(() => {
    if (over) onEnd('gone')
  }, [over, onEnd])

  if (ended) return <SignInResult how={ended} />
  const approves = here.state === 'here' && stepUp?.required === false
  const place = shortPlace(request.origin?.location ?? null)
  const busy = { 'aria-disabled': answer.isPending || held || undefined }
  const pressed = answer.isPending ? answer.variables : undefined
  return (
    <article aria-label={`${request.origin?.device ?? '알 수 없는 기기'}에서 온 로그인 요청`} className="flex flex-col gap-5">
      <RequestFacts rows={[
        ['기기', request.origin?.device ?? (request.contextLabel || '알 수 없음')],
        ['위치', place ? <Flagged key="place" code={request.origin?.location.country}>{place}</Flagged> : '알 수 없음'],
        ['요청 시각', formatTime(request.createdAt)],
        ['남은 시간', <span key="left" className="tabular-nums">{clockText(left)}</span>],
      ]} />
      {where}
      {approves ? (
        <div role="group" aria-labelledby={`${id}-numbers`} className="flex flex-col items-center gap-3 text-center">
          <p id={`${id}-numbers`} className="text-sm font-medium text-balance break-keep text-ink">로그인하는 화면에 보이는 숫자를 누르세요</p>
          <div className="grid w-full grid-cols-3 gap-3">
            {request.options.map((number) => (
              <Button key={number} type="button" variant="outline" {...busy} className="h-16 text-2xl font-semibold tabular-nums aria-disabled:opacity-60"
                aria-label={`숫자 ${number}`} onClick={() => answer.isPending || held || answer.mutate(number)}>
                {pressed === number ? <Spinner data-icon="inline-start" /> : null}
                {number}
              </Button>
            ))}
          </div>
          <p className="text-[13px] text-balance break-keep text-ink-2">직접 로그인하는 중이 아니라면 거절하세요.</p>
        </div>
      ) : here.state === 'elsewhere' && here.computer ? (
        <SentTo deliveries={request.deliveries ?? []} resend={() => resendRequest(request.id)} />
      ) : null}
      {problem ? (
        <Alert variant="warning">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      ) : null}
      {!approves ? <p className="text-center text-sm text-balance break-keep text-ink">내가 로그인하던 게 아니라면 여기서 거절하세요.</p> : null}
      <Button type="button" variant="destructive" size="lg" {...busy} className={cn('w-full aria-disabled:opacity-60')} onClick={() => answer.isPending || held || answer.mutate(null)}>
        {pressed === null ? <Spinner data-icon="inline-start" /> : null}
        거절하기
      </Button>
    </article>
  )
}

function SignInResult({ how }: { how: SignInEnd }) {
  const { icon: Icon, tone, title, text } = SIGN_IN_ENDED[how]
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const active = document.activeElement
    if (!active || active === document.body) box.current?.focus()
  }, [])
  return (
    <div ref={box} tabIndex={-1} role="group" aria-label={title} className="flex flex-col items-center gap-3 py-4 text-center break-keep outline-none">
      <Icon aria-hidden="true" className={cn('size-[22px]', tone)} />
      <div className="flex max-w-sm flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-pretty text-ink">{title}</h2>
        <p className="text-sm text-pretty text-ink-2">{text}</p>
      </div>
      {how === 'denied' ? (
        <Button variant="outline" size="lg" asChild>
          <Link to="/security" search={{ view: 'password' }}>비밀번호 바꾸기</Link>
        </Button>
      ) : null}
    </div>
  )
}

function useSecondsLeft(expiresAt: string, running: boolean): number {
  const [until] = useState(() => Date.now() + lifetimeOf(expiresAt, Date.now()))
  const [left, setLeft] = useState(() => Math.ceil((until - Date.now()) / 1000))
  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setLeft(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000)
    return () => clearInterval(timer)
  }, [until, running])
  return left
}
