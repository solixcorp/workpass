import { CircleAlertIcon, TimerOffIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription } from '@/components/ui/field'
import { ApiError } from '@/lib/api'
import { isBusy, type Attempts, type AttemptState } from '@/lib/attempt'
import {
  browserLabel,
  clockText,
  lifetimeOf,
  pollPush,
  requestPush,
  watchPush,
  type PushChallenge,
  type PushStatus,
} from '@/lib/push-challenge'
import type { StepUpMethodUi } from '@/lib/step-up'
import { ActionButton } from './attempt-controls'

type Sent = PushChallenge & { lifetime: number }

/**
 * Shows a number here that is pressed on another device. Sending the request is an attempt on the form's clock.
 * The wait is not: it is the person's time, so everything else on the screen stays usable and going another
 * way simply ends it.
 */
export function PushApproval({
  state,
  attempts,
  name,
  method,
  refuse,
  onApproved,
}: {
  state: AttemptState
  attempts: Attempts
  /** The name under which what follows the approval runs. */
  name: string
  method: StepUpMethodUi
  refuse: (cause: unknown, message: string) => never
  onApproved: () => void
}) {
  const [sent, setSent] = useState<Sent | null>(null)
  const [status, setStatus] = useState<PushStatus>('pending')
  const [trouble, setTrouble] = useState(false)
  const panel = useRef<HTMLDivElement>(null)
  const passedOn = useRef(false)
  const busy = isBusy(state)

  useEffect(() => {
    if (!sent) return
    // The button that was pressed is gone.
    panel.current?.focus()
    return watchPush({
      poll: (signal) => pollPush(sent.challengeId, signal),
      lifetime: sent.lifetime,
      onEnd: setStatus,
      onTrouble: setTrouble,
    })
  }, [sent])

  // Another control may be running just now (going back, for one): what the person pressed last goes first.
  useEffect(() => {
    if (status !== 'approved' || busy || passedOn.current) return
    passedOn.current = true
    onApproved()
  }, [status, busy, onApproved])

  function send() {
    attempts.start(`${name}:send`, async (attempt) => {
      const challenge = await attempt
        .request((signal) => requestPush(browserLabel(navigator.userAgent), signal))
        .catch((cause: unknown) =>
          refuse(cause, cause instanceof ApiError && cause.status === 409 ? '승인할 수 있는 기기가 없어요. 다른 방법으로 확인하세요.' : '승인 요청을 보내지 못했어요. 다른 방법으로 확인하세요.'),
        )
      await attempt.answered()
      setStatus('pending')
      setTrouble(false)
      setSent({ ...challenge, lifetime: lifetimeOf(challenge.expiresAt, Date.now()) })
    })
  }

  const waiting = sent !== null && status === 'pending'
  const sendButton = (label: string) => (
    <ActionButton state={state} attempts={attempts} name={`${name}:send`} label={label} type="button" size="lg" className="w-full" onPress={send} />
  )

  return (
    <Field>
      {/* Always there, so a screen reader hears what changes in it. */}
      <p role="status" className="sr-only">
        {waiting ? `승인 요청을 보냈어요. 다른 기기에서 누를 숫자: ${sent.number}.` : status === 'approved' ? '승인됐어요.' : ''}
      </p>
      {!sent ? (
        <>
          <FieldDescription>{method.send?.hint}</FieldDescription>
          {sendButton(method.send?.label ?? method.label)}
        </>
      ) : waiting ? (
        <div ref={panel} tabIndex={-1} role="group" aria-label="승인을 기다리는 중" className="flex flex-col gap-3 outline-none">
          <div className="flex flex-col items-center gap-1 rounded-lg bg-tint px-4 py-5 text-center">
            <span className="text-[13px] text-ink-2">다른 기기에서 이 숫자를 누르세요</span>
            <span className="text-[56px] leading-[1.15] font-semibold tracking-[0.02em] text-ink tabular-nums">{sent.number}</span>
            <TimeLeft key={sent.challengeId} lifetime={sent.lifetime} />
          </div>
          <p className="text-[13px] leading-[1.55] text-ink-2 break-keep">
            {trouble
              ? '연결이 고르지 않아서 승인됐는지 계속 확인하고 있어요. 요청은 그대로 있어요.'
              : '승인 기기로 등록한 기기에서 WorkPass를 열고 보안 메뉴로 가면 요청이 보여요.'}
          </p>
          <Button type="button" variant="outline" size="lg" className="w-full" onClick={() => setSent(null)}>
            취소
          </Button>
        </div>
      ) : status === 'approved' ? (
        <div ref={panel} tabIndex={-1} className="flex flex-col gap-3 outline-none">
          <FieldDescription>다른 기기에서 승인했어요.</FieldDescription>
          <ActionButton state={state} attempts={attempts} name={name} label="계속" type="button" size="lg" className="w-full" onPress={onApproved} />
        </div>
      ) : (
        <>
          <Alert variant={status === 'denied' ? 'destructive' : 'warning'}>
            {status === 'denied' ? <CircleAlertIcon /> : <TimerOffIcon />}
            <AlertTitle>{status === 'denied' ? '요청이 거절됐어요' : '승인 시간이 지났어요'}</AlertTitle>
            <AlertDescription>
              {status === 'denied' ? '다른 숫자를 눌러도 거절돼요. 새 요청을 보내면 숫자도 새로 나와요.' : '새 요청을 보내고 3분 안에 숫자를 누르세요.'}
            </AlertDescription>
          </Alert>
          {sendButton('새 요청 보내기')}
        </>
      )}
    </Field>
  )
}

/** Counts down on its own; when the request is really over, the server says so. */
function TimeLeft({ lifetime }: { lifetime: number }) {
  const [until] = useState(() => Date.now() + lifetime)
  const [left, setLeft] = useState(() => Math.ceil(lifetime / 1000))
  useEffect(() => {
    const timer = setInterval(() => setLeft(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000)
    return () => clearInterval(timer)
  }, [until])
  return <span className="text-[13px] text-ink-2 tabular-nums">{clockText(left)} 남음</span>
}
