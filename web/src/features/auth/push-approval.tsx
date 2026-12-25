import { thisDevice } from '@/lib/device-hint'
import { CircleAlertIcon, SmartphoneIcon, TabletIcon, TimerOffIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription } from '@/components/ui/field'
import { ApiError } from '@/lib/api'
import { isBusy, type Attempts, type AttemptState } from '@/lib/attempt'
import {
  clockText,
  lifetimeOf,
  pollPush,
  requestPush,
  watchPush,
  type PushChallenge,
  type PushStatus,
} from '@/lib/push-challenge'
import { viaText, type Delivery } from '@/lib/deliveries'
import { localDeviceIds } from '@/lib/push-device'
import type { StepUpMethodUi } from '@/lib/step-up'
import { ActionButton } from './attempt-controls'

type Sent = PushChallenge & { lifetime: number }

function sendError(cause: unknown): string {
  if (cause instanceof ApiError && cause.status === 409) {
    const reason = (cause.body as { reason?: string } | null)?.reason
    if (reason === 'same_approval_device' || reason === 'approval_device_required' || reason === 'device_unavailable') return cause.message
    return '요청이 끝났어요. 앱을 다시 열어 주세요.'
  }
  if (cause instanceof ApiError && cause.status === 429) {
    const minutes = Math.max(1, Math.ceil((cause.retryAfter ?? 60) / 60))
    return `요청을 너무 많이 보냈어요. ${minutes}분 뒤에 다시 보내거나 다른 방법으로 확인하세요.`
  }
  return '승인 요청을 보내지 못했어요. 다른 방법으로 확인하세요.'
}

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
  appOpening,
  refuse,
  onApproved,
}: {
  state: AttemptState
  attempts: Attempts
  /** The name under which what follows the approval runs. */
  name: string
  method: StepUpMethodUi
  appOpening?: string
  refuse: (cause: unknown, message: string) => never
  onApproved: () => void
}) {
  const [sent, setSent] = useState<Sent | null>(null)
  const [deliveries, setDeliveries] = useState<Delivery[]>([])
  const [status, setStatus] = useState<PushStatus>('pending')
  const [trouble, setTrouble] = useState(false)
  const [replaced, setReplaced] = useState(false)
  const panel = useRef<HTMLDivElement>(null)
  const passedOn = useRef(false)
  const busy = isBusy(state)

  useEffect(() => {
    if (!sent) return
    // The button that was pressed is gone.
    panel.current?.focus()
    return watchPush({
      poll: async (signal) => {
        const answer = await pollPush(sent.challengeId, signal)
        // A text or notification the provider did not take is no longer claimed.
        if (answer.deliveries) setDeliveries(answer.deliveries)
        if (answer.replaced) setReplaced(true)
        return answer
      },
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

  const control = (deviceId?: string) => (deviceId ? `${name}:send:${deviceId}` : `${name}:send`)

  function send(deviceId?: string) {
    attempts.start(control(deviceId), async (attempt) => {
      const here = await localDeviceIds()
      const challenge = await attempt
        .request((signal) => requestPush(thisDevice(), signal, appOpening, here, deviceId))
        .catch((cause: unknown) => refuse(cause, sendError(cause)))
      await attempt.answered()
      setStatus('pending')
      setTrouble(false)
      setReplaced(false)
      setDeliveries(challenge.deliveries ?? [])
      setSent({ ...challenge, lifetime: lifetimeOf(challenge.expiresAt, Date.now()) })
    })
  }

  const waiting = sent !== null && status === 'pending'
  // One button for each device, by its name; without the names, one that tells them all.
  const devices = method.devices ?? []
  const sendButtons = (fallback: string) => devices.length ? (
    <div className="flex flex-col gap-2">
      {devices.map((device, index) => {
        // Two of the same model are told apart by their order.
        const same = devices.slice(0, index).filter((other) => other.label === device.label).length
        const label = same ? `${device.label} (${same + 1})` : device.label
        return (
          <ActionButton key={device.id} state={state} attempts={attempts} name={control(device.id)} label={`${label}에 보내기`} type="button" size="lg"
            variant={index ? 'outline' : 'default'} icon={device.kind === 'tablet' ? <TabletIcon /> : <SmartphoneIcon />} className="w-full" onPress={() => send(device.id)} />
        )
      })}
    </div>
  ) : (
    <ActionButton state={state} attempts={attempts} name={control()} label={fallback} type="button" size="lg" className="w-full" onPress={() => send()} />
  )

  return (
    <Field>
      {/* Always there, so a screen reader hears what changes in it. */}
      <p role="status" className="sr-only">
        {waiting ? `승인 요청을 보냈어요. 다른 기기에서 누를 숫자: ${sent.number}.` : status === 'approved' ? '승인됐어요.' : ''}
      </p>
      {!sent ? (
        <>
          <p className="text-center text-[15px] leading-[1.6] text-ink break-keep">{method.send?.hint}</p>
          {sendButtons(method.send?.label ?? method.label)}
        </>
      ) : waiting ? (
        <div ref={panel} tabIndex={-1} role="group" aria-label="승인을 기다리는 중" className="flex flex-col gap-3 outline-none">
          <div className="flex flex-col items-center gap-1 rounded-lg bg-tint px-4 py-5 text-center">
            <span className="text-[15px] text-ink break-keep">{deliveries.length === 1 ? `${deliveries[0]!.label}에서` : '다른 기기에서'} 이 숫자를 누르세요</span>
            <span className="text-[56px] leading-[1.15] font-semibold tracking-[0.02em] text-ink tabular-nums">{sent.number}</span>
            <TimeLeft key={sent.challengeId} lifetime={sent.lifetime} />
          </div>
          {trouble ? (
            <p className="text-[13px] leading-[1.55] text-ink-2 break-keep">연결이 고르지 않아서 승인됐는지 계속 확인하고 있어요. 요청은 그대로 있어요.</p>
          ) : deliveries.length ? (
            <section aria-label="승인 요청을 받을 기기" className="flex flex-col gap-1.5">
              <h3 className="text-sm font-medium text-ink-2">승인 요청을 받을 기기</h3>
              <ul className="flex flex-col divide-y rounded-lg border">
                {deliveries.map((delivery, index) => (
                  <li key={index} className="flex min-h-10 items-center gap-2.5 px-3 py-2 text-sm">
                    {delivery.kind === 'tablet' ? <TabletIcon aria-hidden="true" className="size-4 shrink-0 text-ink-2" /> : <SmartphoneIcon aria-hidden="true" className="size-4 shrink-0 text-ink-2" />}
                    <span className="min-w-0 flex-1 break-keep">
                      <span className="font-medium wrap-anywhere text-ink">{delivery.label}</span>
                      <span className="text-ink-2"> · {viaText(delivery)}</span>
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          ) : (
            <p className="text-[13px] leading-[1.55] text-ink-2 break-keep">승인 기기로 등록한 휴대폰이나 태블릿에서 WorkPass를 열면 요청이 보여요.</p>
          )}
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
            <AlertTitle>{status === 'denied' ? '요청이 거절됐어요' : replaced ? '새 요청이 와서 이 요청은 끝났어요' : '승인 시간이 지났어요'}</AlertTitle>
            <AlertDescription>
              {status === 'denied' ? '다른 숫자를 눌러도 거절돼요. 새 요청을 보내면 숫자도 새로 나와요.' : replaced ? '승인 요청은 한 번에 하나만 열려 있어요. 이 화면에서 로그인하려면 새 요청을 보내세요.' : '새 요청을 보내고 3분 안에 숫자를 누르세요.'}
            </AlertDescription>
          </Alert>
          {sendButtons('새 요청 보내기')}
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
