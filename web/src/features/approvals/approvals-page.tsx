import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CircleCheckIcon, CircleSlashIcon, CircleXIcon, ClockIcon, type LucideIcon } from 'lucide-react'
import { cn } from 'cn'
import { useEffect, useId, useRef, useState } from 'react'
import { Flagged } from '@/components/country-flag'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { formatTime } from '@/lib/format'
import { clockText, lifetimeOf } from '@/lib/push-challenge'
import { answerRequest, denyRequest, MissingKey, pushDevicesQuery, pushRequestsQuery, resendRequest, type PushRequest } from '@/lib/push-device'
import { stepUpQuery } from '@/lib/queries'
import { shortPlace } from '@/features/security/sessions'
import { Requests, SentTo } from './ciba-page'
import { useApprovalHere } from './here'
import type { Here } from './where-to-approve'

/**
 * `/a`, where a text message leads: every request waiting for this person's answer, sign-ins and apps alike, in the
 * approval layout. On a phone or tablet that holds a key they are answered here; anywhere else the page says where
 * (where-to-approve.tsx) and can still turn them down.
 */
export function ApprovalsPage() {
  const signIns = useQuery(pushRequestsQuery)
  const here = useApprovalHere('approvals')
  const [seen, setSeen] = useState<PushRequest[]>([])
  const [ended, setEnded] = useState<Record<string, SignInEnd>>({})
  const fresh = signIns.data?.filter((request) => !seen.some(({ id }) => id === request.id)) ?? []
  if (fresh.length) setSeen([...seen, ...fresh])
  const open = seen.filter(({ id }) => !ended[id]).length
  return (
    <Requests
      only={null}
      path="approvals"
      title="승인 요청"
      signIns={{
        open,
        loaded: signIns.isFetched,
        node: seen.length ? seen.map((request) => (
          <SignIn
            key={request.id}
            request={signIns.data?.find(({ id }) => id === request.id) ?? request}
            listed={signIns.data?.some(({ id }) => id === request.id) ?? true}
            here={here}
            ended={ended[request.id] ?? null}
            onEnd={(how) => setEnded((current) => ({ ...current, [request.id]: how }))}
          />
        )) : null,
      }}
    />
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
  if (cause instanceof MissingKey) return '이 브라우저의 승인 키가 없어졌어요. 보안에서 이 기기를 다시 등록하세요.'
  if (cause instanceof ApiError && cause.status === 403 && /[가-힣]/.test(cause.message)) return cause.message
  if (cause instanceof ApiError && (cause.status === 403 || cause.status === 404)) return '이 기기로는 답할 수 없어요. 보안에서 이 기기를 다시 등록하세요.'
  return '답을 보내지 못했어요. 연결을 확인하고 다시 시도하세요.'
}

/** A sign-in waiting for a number, with where it comes from: device, place and time, as far as they are known. */
function SignIn({ request, listed, here, ended, onEnd }: { request: PushRequest; listed: boolean; here: Here; ended: SignInEnd | null; onEnd: (how: SignInEnd) => void }) {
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
  const busy = { 'aria-disabled': answer.isPending || undefined }
  const pressed = answer.isPending ? answer.variables : undefined
  return (
    <article aria-labelledby={`${id}-title`} className="flex flex-col gap-5 not-first-of-type:border-t not-first-of-type:pt-5">
      <div className="flex flex-col gap-1 text-center break-keep">
        <h2 id={`${id}-title`} className="text-lg leading-snug font-semibold tracking-[-0.01em] text-pretty text-ink">로그인 승인 요청</h2>
        <p className="text-[13px] text-ink-2">
          {formatTime(request.createdAt)} 요청 · <span className="tabular-nums">{clockText(left)} 남음</span>
        </p>
      </div>
      <dl className="grid grid-cols-[4.5rem_1fr] gap-x-3 gap-y-1.5 rounded-lg bg-tint px-3.5 py-3 text-[13px]">
        <dt className="text-ink-2">기기</dt>
        <dd className="wrap-anywhere text-ink">{request.origin?.device ?? (request.contextLabel || '알 수 없음')}</dd>
        <dt className="text-ink-2">위치</dt>
        <dd className="wrap-anywhere text-ink">{place ? <Flagged code={request.origin?.location.country}>{place}</Flagged> : '알 수 없음'}</dd>
      </dl>
      {approves ? (
        <div role="group" aria-labelledby={`${id}-numbers`} className="flex flex-col items-center gap-3 text-center">
          <p id={`${id}-numbers`} className="text-sm font-medium text-balance break-keep text-ink">로그인하는 화면에 보이는 숫자를 누르세요</p>
          <div className="grid w-full grid-cols-3 gap-3">
            {request.options.map((number) => (
              <Button key={number} type="button" variant="outline" {...busy} className="h-16 text-2xl font-semibold tabular-nums aria-disabled:opacity-60"
                aria-label={`숫자 ${number}`} onClick={() => answer.isPending || answer.mutate(number)}>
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
      <Button type="button" variant="outline" size="lg" {...busy} className={cn('w-full aria-disabled:opacity-60')} onClick={() => answer.isPending || answer.mutate(null)}>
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
