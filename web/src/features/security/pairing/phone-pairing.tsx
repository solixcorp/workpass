import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckIcon } from 'lucide-react'
import { useCallback, useEffect, useReducer, useRef, useState, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { FieldError } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { isStandalone, thisBrowser } from '@/lib/approval-place'
import { pickIphone } from '@/lib/device-hint'
import { sessionQuery } from '@/lib/queries'
import { PAIRING_POLL_MS, pairingApi, pairingFailure, type PairingStatus, type Round } from '@/lib/pairing/api'
import { createAlignmentDetector, startCamera, type CameraFacing, type CameraFailure, type CameraSample } from '@/lib/pairing/camera'
import { createColourDecoder, type DecodeProgress } from '@/lib/pairing/colours'
import { createSlipDetector } from '@/lib/pairing/slip'
import { initialPhonePairing, isTerminal, phonePhase, reducePhonePairing, type PhonePhase } from '@/lib/pairing/state'
import { enrollThisBrowser } from '@/lib/push-device'
import { platformOf, subscribe, UNBLOCK } from '@/lib/push-notify'
import { UNSURE, useDeviceModel } from './device-model'
import { DeviceModelField } from './device-model-field'
import { ENDED, phoneFailure, type Failure } from './messages'
import { light, UNLIT } from './lit'
import { PhoneStage, type Aim } from './phone-stage'
import { QrStage, type QrAnswer } from './phone-qr'
import { dismissPairing, pairingDismissed, setPairingShowing } from './showing'
import { useWakeLock } from './wake-lock'

const RUNNING: ReadonlyArray<PairingStatus['state']> = ['position', 'ready', 'reading']
const CAMERA_PHASES: readonly PhonePhase[] = ['enable_camera', 'align', 'await_colours', 'calibrate', 'read_colours']
const roundKey = (round: Round) => `${round.attempt}:${round.round}`

type Ended = 'cancelled' | 'failed' | 'expired'

class NotAllowed extends Error {
  readonly why: 'denied' | 'dismissed' | 'failed'
  constructor(why: NotAllowed['why']) {
    super(why)
    this.why = why
  }
}

/**
 * The phone's half of pairing (docs/design/device-pairing.md). Only the installed app pairs: it finds the pairing this
 * account started on a computer, takes it on a tap, reads the colours with the camera and finishes the registration.
 * Without one, or in a browser's tab, `children`: the page as it is, and how to start from a computer.
 */
export function PhonePairing({ children }: { children: ReactNode }) {
  // Closing an ended pairing starts afresh: the installed app goes on looking for the next one.
  const [generation, setGeneration] = useState(0)
  if (!isStandalone()) return <>{children}</>
  return <PairingRun key={generation} onClose={() => setGeneration((value) => value + 1)}>{children}</PairingRun>
}

function PairingRun({ children, onClose }: { children: ReactNode; onClose(): void }) {
  const queryClient = useQueryClient()
  const [here] = useState(() => thisBrowser())
  const [state, dispatch] = useReducer(reducePhonePairing, initialPhonePairing)
  const [problem, setProblem] = useState<Failure | null>(null)
  const [endedBy, setEndedBy] = useState<Ended | null>(null)
  const [offline, setOffline] = useState(false)
  /** This page has had the notification settings back from a claim. A QR pairing found already taken has not. */
  const [loaded, setLoaded] = useState(false)
  const status = state.status
  const shown: PhonePhase = endedBy ?? phonePhase(state)
  const phase: PhonePhase = shown === 'finish' && status?.mode === 'qr' && !loaded ? 'scan_qr' : shown
  const statusRef = useRef(status)
  useEffect(() => { statusRef.current = status }, [status])

  const take = useCallback((value: PairingStatus) => {
    setOffline(false)
    dispatch({ type: 'status', value })
  }, [])
  const lost = useCallback((error: unknown): Failure => {
    const reason = pairingFailure(error)
    if (reason === 'offline') setOffline(true)
    else if (reason === 'not_found' || reason === 'expired') setEndedBy('expired')
    else if (reason === 'cancelled') setEndedBy('cancelled')
    else if (reason === 'attempts_exhausted') setEndedBy('failed')
    return reason
  }, [])

  // ── Finding it ─────────────────────────────────────────────────────────────────────────────────
  // Until this app has taken it, the pairing is only looked at: it may be taken by another phone, or be gone.
  const looking = !endedBy && (!status || status.state === 'waiting_phone') && !state.claiming
  const seen = status?.id
  useEffect(() => {
    if (!looking) return
    const controller = new AbortController()
    const look = () => {
      if (document.hidden) return
      pairingApi.current(controller.signal).then((value) => {
        if (seen && value?.id !== seen) onClose()
        else if (value && !pairingDismissed(value.id)) take(value)
      }, (error: unknown) => { if (pairingFailure(error) === 'offline') setOffline(true) })
    }
    look()
    const timer = window.setInterval(look, 3_000)
    document.addEventListener('visibilitychange', look)
    window.addEventListener('pageshow', look)
    return () => {
      controller.abort()
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', look)
      window.removeEventListener('pageshow', look)
    }
  }, [looking, seen, take]) // eslint-disable-line react-hooks/exhaustive-deps

  // The app takes the pairing with its own key, on the tap that turns the camera on. Opened again later it does so by
  // itself: a repeat gives back the notification settings.
  const claimed = useRef<string | null>(null)
  const claim = useCallback(async (id: string): Promise<boolean> => {
    if (claimed.current === id) return true
    claimed.current = id
    dispatch({ type: 'claiming' })
    try {
      const value = await pairingApi.claim(id)
      setOffline(false)
      dispatch({ type: 'claimed', value })
      return true
    } catch (error) {
      dispatch({ type: 'claim_failed' })
      claimed.current = null
      const reason = lost(error)
      if (reason !== 'offline') setProblem(reason)
      return false
    }
  }, [lost])
  // A pairing in QR mode is taken only by scanning: the value in its code goes with the claim.
  const claimQr = useCallback(async (id: string, qr: string): Promise<QrAnswer> => {
    dispatch({ type: 'claiming' })
    try {
      const value = await pairingApi.claim(id, undefined, qr)
      setOffline(false)
      setLoaded(true)
      dispatch({ type: 'claimed', value })
      return 'ok'
    } catch (error) {
      dispatch({ type: 'claim_failed' })
      const reason = lost(error)
      if (reason === 'invalid_qr') return 'invalid'
      if (reason === 'offline') return 'retry'
      setProblem(reason)
      return 'retry'
    }
  }, [lost])
  const mine = status && status.mode === 'colour' && !isTerminal(status) && status.state !== 'waiting_phone' && !problem ? status.id : null
  useEffect(() => { if (mine) queueMicrotask(() => void claim(mine)) }, [mine, claim])

  // ── Following the server ───────────────────────────────────────────────────────────────────────
  const following = status !== null && status.state !== 'waiting_phone' && !isTerminal(status) && !endedBy
  useEffect(() => {
    if (!status || !following) return
    const id = status.id
    const controller = new AbortController()
    const timer = window.setInterval(() => {
      if (document.hidden) return
      pairingApi.status(id, controller.signal).then(take, lost)
    }, PAIRING_POLL_MS)
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [status?.id, following, take, lost]) // eslint-disable-line react-hooks/exhaustive-deps

  // ── The camera ─────────────────────────────────────────────────────────────────────────────────
  const video = useRef<HTMLVideoElement>(null)
  const run = useRef<{ id: number; abort: AbortController } | null>(null)
  const runs = useRef(0)
  const detector = useRef(createAlignmentDetector())
  const slip = useRef(createSlipDetector())
  const decoder = useRef(createColourDecoder())
  const reading = useRef('')
  const decoded = useRef<{ key: string; code: string } | null>(null)
  const sentOnce = useRef(new Set<string>())
  const lastProgress = useRef('')
  const [aim, setAim] = useState<Aim>('none')
  const [lit, setLit] = useState(UNLIT)
  const [facing, setFacing] = useState<CameraFacing>('environment')
  const [opening, setOpening] = useState(false)

  /** At most one of each request for a round, whatever the polls and the camera say meanwhile. */
  const once = useCallback((what: string) => {
    if (sentOnce.current.has(what)) return false
    sentOnce.current.add(what)
    return true
  }, [])

  const send = useCallback((request: Promise<PairingStatus>) => {
    request.then(take, (error: unknown) => {
      const reason = lost(error)
      // Out of order: the next poll says where things are.
      if (reason !== 'offline' && reason !== 'out_of_order' && !['not_found', 'expired', 'cancelled', 'attempts_exhausted'].includes(reason)) setProblem(reason)
    })
  }, [take, lost])

  /** Spends this attempt early: the reading stopped, so it starts over with placing the phone. */
  const giveUp = useCallback((current: PairingStatus | null, reason: 'moved' | 'unreadable') => {
    if (!current || (current.state !== 'ready' && current.state !== 'reading')) return
    decoded.current = null
    if (once(`retry:${current.id}:${roundKey(current)}`)) send(pairingApi.retry(current.id, current, reason))
  }, [send, once])

  const submit = useCallback(() => {
    const current = statusRef.current
    const result = decoded.current
    if (!current || !result || current.state !== 'reading' || result.key !== roundKey(current)) return
    if (once(`read:${current.id}:${result.key}`)) send(pairingApi.read(current.id, current, result.code))
  }, [send, once])

  useEffect(() => {
    if (state.camera === 'hidden' || state.camera === 'interrupted' || state.camera === 'changed') giveUp(status, 'moved')
  }, [state.camera, status, giveUp])

  const sample = useCallback((value: CameraSample) => {
    const current = statusRef.current
    if (!current || !RUNNING.includes(current.state)) return
    const key = roundKey(current)
    if (key !== reading.current) {
      // A new attempt or round: nothing read for the last one counts.
      reading.current = key
      decoder.current.reset()
      detector.current.reset()
      slip.current.reset()
      decoded.current = null
      lastProgress.current = ''
    }
    if (current.state === 'position') {
      const next: Aim = value.alignmentCoverage < 0.12 ? 'none' : value.alignmentCoverage < 0.55 ? 'far' : 'close'
      setAim((previous) => previous === next ? previous : next)
      if (detector.current.sample(value) && current.round === 1 && once(`ready:${current.id}:${key}`)) send(pairingApi.ready(current.id, current))
      return
    }
    if (sentOnce.current.has(`retry:${current.id}:${key}`) || decoded.current) return
    if (slip.current.sample(value)) { giveUp(current, 'moved'); return }
    const progress: DecodeProgress = decoder.current.sample({ at: value.at, rgb: value.rgb })
    const said = progress.phase === 'reading' || progress.phase === 'calibrated' ? `${progress.phase}:${progress.symbols}` : progress.phase
    if (said !== lastProgress.current) {
      lastProgress.current = said
      dispatch({ type: 'decode', round: current, value: progress })
      if (progress.phase === 'reading') setLit((value) => light(value, current, progress.symbols, progress.colour))
    }
    if (progress.phase === 'decoded') {
      decoded.current = { key, code: progress.code }
      submit()
    } else if (progress.phase === 'unreadable' && !slip.current.pending) giveUp(current, 'unreadable')
  }, [send, submit, giveUp, once])

  // A result decoded while the poll still said `ready` goes once the server says `reading`.
  useEffect(() => { submit() }, [status, submit])

  const stopCamera = useCallback(() => {
    const held = run.current
    run.current = null
    held?.abort.abort()
  }, [])

  const turnOn = useCallback(async (side: CameraFacing) => {
    const element = video.current, current = statusRef.current
    if (!element || !current) return
    stopCamera()
    const abort = new AbortController()
    const id = ++runs.current
    setOpening(true)
    setFacing(side)
    if (!await claim(current.id)) { setOpening(false); return }
    if (abort.signal.aborted) { setOpening(false); return }
    const result = await startCamera({
      facing: side, video: element, signal: abort.signal, sample,
      stopped: (reason: CameraFailure) => {
        if (run.current?.id !== id) return
        run.current = null
        dispatch({ type: 'camera', value: reason })
        giveUp(statusRef.current, 'moved')
      },
    })
    setOpening(false)
    if (abort.signal.aborted) return
    if (!result.ok) { dispatch({ type: 'camera', value: result.reason }); return }
    run.current = { id, abort }
    reading.current = ''
    setAim('none')
    dispatch({ type: 'camera', value: 'on' })
  }, [sample, stopCamera, giveUp, claim])

  // Off for good once nothing more is read: verified, or ended.
  const reads = status !== null && (status.state === 'waiting_phone' || RUNNING.includes(status.state)) && !endedBy
  useEffect(() => { if (!reads) stopCamera() }, [reads, stopCamera])
  useEffect(() => stopCamera, [stopCamera])

  // A round that runs out without an answer: the attempt is spent and placing starts again.
  useEffect(() => {
    if (!status || (status.state !== 'ready' && status.state !== 'reading') || status.roundExpiresAt === null) return
    const current = status
    const timer = window.setTimeout(() => {
      const now = statusRef.current
      if (now && roundKey(now) === roundKey(current) && (now.state === 'ready' || now.state === 'reading') &&
        once(`retry:${now.id}:${roundKey(now)}`)) send(pairingApi.retry(now.id, now))
    }, Math.max(0, current.roundExpiresAt! - current.now) + 400)
    return () => window.clearTimeout(timer)
  }, [status?.id, status?.attempt, status?.round, status?.state, status?.roundExpiresAt, send, once]) // eslint-disable-line react-hooks/exhaustive-deps

  // A short buzz when a round is accepted, where the phone has one.
  const accepted = status ? (status.state === 'verified' ? 2 : status.round === 2 ? 1 : 0) : 0
  useEffect(() => { if (accepted) navigator.vibrate?.(25) }, [accepted])

  useWakeLock(CAMERA_PHASES.includes(phase) || phase === 'scan_qr' || phase === 'finish')
  const visible = phase !== 'idle' || problem !== null
  useEffect(() => {
    setPairingShowing(visible)
    return () => setPairingShowing(false)
  }, [visible])

  const cancel = useMutation({
    mutationFn: () => pairingApi.cancel(status!.id),
    onSuccess: take,
    onError: lost,
  })

  const close = () => {
    if (status) dismissPairing(status.id)
    stopCamera()
    onClose()
  }

  // ── What the page shows ────────────────────────────────────────────────────────────────────────
  if (phase === 'idle' && !problem) return <>{children}</>
  const ios = here.os === 'ios' || here.os === 'ipados'
  let body: ReactNode
  if (problem && phase !== 'complete' && !['cancelled', 'failed', 'expired'].includes(phase)) {
    const said = phoneFailure(problem)
    body = (
      <Step title={said.title} text={said.text}>
        <Button size="lg" className="w-full" onClick={close}>확인</Button>
      </Step>
    )
  } else if (phase === 'scan_qr') {
    const again = status!.state !== 'waiting_phone'
    body = (
      <QrStage
        key={status!.id} id={status!.id} again={again} ios={ios} offline={offline} cancelling={cancel.isPending}
        onScanned={(qr) => claimQr(status!.id, qr)} onCancel={() => { if (again) cancel.mutate(); else close() }}
      />
    )
  } else if (CAMERA_PHASES.includes(phase)) {
    body = (
      <PhoneStage
        video={video} phase={phase} status={status!} camera={state.camera} aim={aim} ios={ios}
        facing={facing} opening={opening} lit={lit.attempt === status!.attempt ? lit : UNLIT}
        offline={offline} cancelling={cancel.isPending}
        onCamera={(side) => void turnOn(side)} onCancel={() => { if (status!.state === 'waiting_phone') close(); else cancel.mutate() }}
      />
    )
  } else if (phase === 'finish') {
    body = <FinishStep status={status!} notifications={state.notifications} onDone={(value) => {
      void queryClient.invalidateQueries({ queryKey: ['push'] })
      take(value)
    }} />
  } else if (phase === 'complete') {
    body = (
      <Step title="승인 기기로 등록했어요" text="이제 다른 곳에서 로그인할 때 이 휴대폰에서 숫자를 눌러 승인해요. 컴퓨터 화면도 저절로 바뀌어요." done>
        <Button size="lg" className="w-full" onClick={close}>확인</Button>
      </Step>
    )
  } else {
    const said = ENDED[phase as Ended].phone
    body = (
      <Step title={said.title} text={said.text}>
        <Button size="lg" className="w-full" onClick={close}>확인</Button>
      </Step>
    )
  }

  return (
    <section aria-label="휴대폰 등록" className="relative flex flex-col gap-4">
      {offline ? <p role="status" className="rounded-lg bg-warn-soft px-3.5 py-2.5 text-[13px] text-pretty break-keep text-warn-text">인터넷 연결이 끊겼어요. 연결되면 이어서 해요.</p> : null}
      {body}
    </section>
  )
}

export function Step({ title, text, done, children }: { title: string; text: ReactNode; done?: boolean; children?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null)
  // Each new step is said once, from its heading; nothing else on the page speaks.
  useEffect(() => { heading.current?.focus({ preventScroll: true }) }, [title])
  return (
    <div className="flex flex-col gap-4 break-keep">
      <div className="flex flex-col gap-1.5">
        <h2 ref={heading} tabIndex={-1} className="flex items-center gap-2 text-lg leading-[1.35] font-semibold tracking-[-0.01em] text-pretty text-ink outline-none">
          {done ? <CheckIcon aria-hidden="true" className="size-5 text-ok-text" /> : null}
          {title}
        </h2>
        <div className="text-sm leading-[1.6] text-pretty text-ink-2">{text}</div>
      </div>
      {children}
    </div>
  )
}

export function FinishStep({ status, notifications, onDone }: {
  status: PairingStatus; notifications: { publicKey: string } | null; onDone(value: PairingStatus): void
}) {
  const device = useDeviceModel()
  const finish = useMutation({
    mutationFn: async () => {
      // The browser asks only while the tap is fresh: before anything that waits.
      const subscription = notifications ? await subscribe(notifications.publicKey).catch(() => 'failed' as const) : null
      if (typeof subscription === 'string') throw new NotAllowed(subscription)
      if (device.choices && device.model !== UNSURE) pickIphone(device.model)
      try {
        await enrollThisBrowser(device.model, subscription, status.id)
      } catch (error) {
        // The answer may have been lost after the server took the device.
        const now = await pairingApi.status(status.id).catch(() => null)
        if (now?.state === 'complete') return now
        throw error
      }
      return await pairingApi.status(status.id).catch(() => ({ ...status, state: 'complete' as const }))
    },
    onSuccess: onDone,
  })
  const error = finish.error
  const message = error instanceof NotAllowed
    ? error.why === 'denied'
      ? `알림이 막혀 있어서 등록하지 못했어요. ${UNBLOCK[platformOf(navigator.userAgent, navigator.maxTouchPoints > 1)]}`
      : error.why === 'dismissed' ? '알림을 허용해야 등록돼요. 다시 누르고 ‘허용’을 고르세요.' : '알림을 켜지 못했어요. 다시 누르세요.'
    : error instanceof ApiError ? phoneFailure(pairingFailure(error)).text
      : error ? '이 휴대폰에 승인 키를 저장하지 못했어요. 다시 누르세요.' : null
  return (
    <Step title="이름과 알림을 정하세요" text={notifications ? '승인 요청은 알림으로 와요. 아래 버튼을 누르고 알림을 허용하면 등록이 끝나요. 2분 안에 마치세요.' : '아래 버튼을 누르면 등록이 끝나요. 2분 안에 마치세요.'}>
      <DeviceModelField {...device} disabled={finish.isPending} />
      {message ? <FieldError>{message}</FieldError> : null}
      <Button size="lg" className="w-full" disabled={finish.isPending || !device.model} onClick={() => finish.mutate()}>
        {finish.isPending ? <Spinner data-icon="inline-start" /> : null}
        {notifications ? '알림 허용하고 등록하기' : '등록하기'}
      </Button>
    </Step>
  )
}

/** Without a pairing on a phone: registering starts on a computer. */
export function StartFromComputer({ installed }: { installed: boolean }) {
  const account = useQuery(sessionQuery).data?.user.email
  return (
    <section aria-labelledby="pair-from-computer" className="flex flex-col gap-2 rounded-lg border px-4 py-4 break-keep">
      <h2 id="pair-from-computer" className="text-md font-semibold tracking-[-0.01em] text-ink">승인 기기 등록은 컴퓨터에서 시작해요</h2>
      <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px] text-pretty text-ink-2">
        <li>컴퓨터에서 WorkPass에 로그인하고 보안 &gt; 승인 기기를 여세요.</li>
        <li>‘내 기기 등록하기’를 누르세요.</li>
        <li>{installed ? '이 화면이 저절로 바뀌면 안내를 따르세요.' : '이 휴대폰에서는 홈 화면에 설치한 WorkPass 앱을 여세요.'}</li>
      </ol>
      {installed && account ? <p className="text-[13px] text-pretty wrap-anywhere text-ink-3">컴퓨터에서도 {account} 계정으로 로그인해야 해요.</p> : null}
    </section>
  )
}
