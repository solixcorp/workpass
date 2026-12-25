import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BellRingIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { clockText, lifetimeOf } from '@/lib/push-challenge'
import { answerRequest, MissingKey, pushDevicesQuery, pushRequestsQuery, type PushRequest } from '@/lib/push-device'
import { sessionQuery, stepUpQuery } from '@/lib/queries'
import { Flagged } from '@/components/country-flag'
import { thisBrowser } from '@/lib/approval-place'
import { shortPlace } from './sessions'

function answerError(cause: unknown): string {
  if (cause instanceof MissingKey) return '이 브라우저의 승인 키가 없어졌어요. 기기를 해제하고 다시 등록하세요.'
  if (cause instanceof ApiError && cause.status === 409) return '이미 끝났거나 시간이 지난 요청이에요.'
  // The server says in Korean why this session may not answer; its other refusals are about the key.
  if (cause instanceof ApiError && cause.status === 403 && /[가-힣]/.test(cause.message)) return cause.message
  if (cause instanceof ApiError && (cause.status === 403 || cause.status === 404)) return '이 기기로는 답할 수 없어요. 기기를 해제하고 다시 등록하세요.'
  return '답을 보내지 못했어요. 연결을 확인하고 다시 시도하세요.'
}

/**
 * Sign-ins waiting for this browser's yes or no, at the top of the page. Nothing at all while there are none,
 * on a browser that is no approval device, and in a session that still owes a second factor itself: that one
 * must not approve its own sign-in.
 */
export function PushRequests() {
  const { data: devices } = useQuery(pushDevicesQuery)
  const { data: stepUp } = useQuery(stepUpQuery)
  const [browser] = useState(() => thisBrowser())
  const here = devices?.here ?? null
  // Only a phone or tablet answers; a computer registered before that rule shows nothing here.
  const mayAnswer = here !== null && here.usable !== false && browser.kind !== 'computer' && stepUp?.required === false
  const requests = useQuery({ ...pushRequestsQuery, enabled: mayAnswer })
  if (!mayAnswer || !requests.data?.length) return null

  return (
    <section aria-label="로그인 승인 요청" className="flex flex-col gap-3">
      {requests.data.map((request) => (
        <Request key={request.id} request={request} deviceId={here.id} />
      ))}
    </section>
  )
}

function Request({ request, deviceId }: { request: PushRequest; deviceId: string }) {
  const queryClient = useQueryClient()
  const { data: session } = useQuery(sessionQuery)
  const answer = useMutation({
    mutationFn: (number: number | null) => answerRequest(deviceId, request, number),
    onSuccess: (status, number) => {
      if (status === 'approved') toast.success('로그인을 승인했어요.')
      else if (number !== null) toast.error('숫자가 달라서 거절됐어요. 로그인하는 화면에서 새 요청을 보내세요.')
      // Whoever gets this far has already passed the password.
      else toast.warning('요청을 거절했어요.', { description: '직접 로그인하던 게 아니라면 비밀번호를 바로 바꾸세요.', duration: 12_000 })
    },
    onError: (cause) => toast.error(answerError(cause)),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['push'] }),
  })
  const left = useSecondsLeft(request.expiresAt)
  const place = shortPlace(request.origin?.location ?? null)

  return (
    <Alert variant="warning">
      <BellRingIcon />
      <AlertTitle>로그인을 승인할까요?</AlertTitle>
      <AlertDescription>
        <div className="flex flex-col gap-3.5">
          <p className="break-keep">로그인하는 화면에 보이는 숫자를 누르세요. 직접 로그인하는 중이 아니라면 거절하세요.</p>
          <dl className="grid grid-cols-[5rem_1fr] gap-x-3 gap-y-1 text-[13px]">
            <dt>계정</dt>
            <dd className="wrap-anywhere text-ink">{session?.user.email}</dd>
            <dt>기기</dt>
            <dd className="wrap-anywhere text-ink">{request.origin?.device ?? (request.contextLabel || '알 수 없음')}</dd>
            {place ? (
              <>
                <dt>위치</dt>
                <dd className="wrap-anywhere text-ink"><Flagged code={request.origin?.location.country}>{place}</Flagged></dd>
              </>
            ) : null}
            <dt>요청 시각</dt>
            <dd className="text-ink">
              {formatDateTime(request.createdAt)} <span className="tabular-nums">({clockText(left)} 남음)</span>
            </dd>
          </dl>
          <div className="grid grid-cols-3 gap-2 sm:flex sm:items-center">
            {request.options.map((number) => (
              <Button
                key={number}
                variant="outline"
                size="lg"
                className="bg-background sm:min-w-18 text-lg font-semibold tabular-nums"
                aria-label={`숫자 ${number}`}
                disabled={answer.isPending}
                onClick={() => answer.mutate(number)}
              >
                {number}
              </Button>
            ))}
            <Button variant="destructive-ghost" size="lg" className="col-span-3" disabled={answer.isPending} onClick={() => answer.mutate(null)}>
              거절
            </Button>
          </div>
        </div>
      </AlertDescription>
    </Alert>
  )
}

function useSecondsLeft(expiresAt: string): number {
  const [until] = useState(() => Date.now() + lifetimeOf(expiresAt, Date.now()))
  const [left, setLeft] = useState(() => Math.ceil((until - Date.now()) / 1000))
  useEffect(() => {
    const timer = setInterval(() => setLeft(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000)
    return () => clearInterval(timer)
  }, [until])
  return left
}
