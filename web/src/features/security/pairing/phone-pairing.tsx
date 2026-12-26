import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CameraIcon, CheckIcon } from 'lucide-react'
import { useCallback, useEffect, useReducer, useRef, useState, useSyncExternalStore, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { FieldError } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { isStandalone, thisBrowser } from '@/lib/approval-place'
import { pickIphone } from '@/lib/device-hint'
import { sessionQuery } from '@/lib/queries'
import { installOffered, installSteps, justInstalled, promptInstall, subscribeInstall } from '@/lib/install'
import { openLink } from '@/lib/open-in-browser'
import { PAIRING_ATTEMPTS, PAIRING_POLL_MS, pairingApi, pairingFailure, type PairingStatus, type Round } from '@/lib/pairing/api'
import { createAlignmentDetector, startCamera, type CameraFacing, type CameraFailure, type CameraSample } from '@/lib/pairing/camera'
import { createColourDecoder, type DecodeProgress } from '@/lib/pairing/colours'
import { dropPairingLink, heldPairingLink, PAIRING_PATH } from '@/lib/pairing/link'
import { signOutEverywhere, signOutSteps } from '@/lib/sign-out'
import { outlineFor } from '@/lib/pairing/outline'
import { createSlipDetector } from '@/lib/pairing/slip'
import { initialPhonePairing, isTerminal, phonePhase, reducePhonePairing, type PhonePhase } from '@/lib/pairing/state'
import { enrollThisBrowser } from '@/lib/push-device'
import { platformOf, subscribe, UNBLOCK } from '@/lib/push-notify'
import { UNSURE, useDeviceModel } from './device-model'
import { DeviceModelField } from './device-model-field'
import { attemptsLeft, cameraText, ENDED, phoneFailure, RETRY, type Failure } from './messages'
import { DATA_FRAMES } from './pc-shared'
import { setPairingShowing } from './showing'
import { useWakeLock } from './wake-lock'

const RUNNING: ReadonlyArray<PairingStatus['state']> = ['position', 'ready', 'reading']
const CAMERA_PHASES: readonly PhonePhase[] = ['enable_camera', 'align', 'await_colours', 'calibrate', 'read_colours']
/** Pairings this document has shown the end of: finding them again (GET /current keeps a finished one briefly) shows nothing. */
const dismissed = new Set<string>()
const roundKey = (round: Round) => `${round.attempt}:${round.round}`

type Ended = 'cancelled' | 'failed' | 'expired'
type Aim = 'none' | 'far' | 'close'

class NotAllowed extends Error {
  readonly why: 'denied' | 'dismissed' | 'failed'
  constructor(why: NotAllowed['why']) {
    super(why)
    this.why = why
  }
}

/**
 * The phone's half of pairing (docs/design/device-pairing.md). In the browser opened from the QR code it joins and
 * leads to installing the app. In the installed app it finds the pairing itself, claims it, reads the colours with the
 * camera and finishes the registration. Without a pairing, `children`: the page as it is, and how to start from a
 * computer.
 */
export function PhonePairing({ children }: { children: ReactNode }) {
  // Closing an ended pairing starts afresh: the installed app goes on looking for the next one.
  const [generation, setGeneration] = useState(0)
  return <PairingRun key={generation} onClose={() => setGeneration((value) => value + 1)}>{children}</PairingRun>
}

function PairingRun({ children, onClose }: { children: ReactNode; onClose(): void }) {
  const queryClient = useQueryClient()
  const [here] = useState(() => thisBrowser())
  const [installed] = useState(() => isStandalone())
  const [state, dispatch] = useReducer(reducePhonePairing, { hasLink: heldPairingLink() !== null, installed }, initialPhonePairing)
  const [problem, setProblem] = useState<Failure | null>(null)
  const [endedBy, setEndedBy] = useState<Ended | null>(null)
  const [offline, setOffline] = useState(false)
  const status = state.status
  const phase: PhonePhase = endedBy ?? phonePhase(state)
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

  // ── Joining from the QR code, in the browser ────────────────────────────────────────────────────
  const joining = useRef(false)
  const join = useCallback(() => {
    const link = heldPairingLink()
    if (!link || joining.current) return
    joining.current = true
    setProblem(null)
    pairingApi.join(link).then((value) => {
      dropPairingLink()
      take(value)
    }, async (error: unknown) => {
      const reason = pairingFailure(error)
      if (reason === 'wrong_account') { setProblem(reason); return }
      if (reason === 'offline' || reason === 'limit' || reason === 'unavailable' || reason === 'unknown') {
        joining.current = false
        setProblem(reason)
        return
      }
      // Joined already, from this browser or from the app opened on the same link: follow the pairing as it is.
      if (reason === 'out_of_order') {
        const value = await pairingApi.status(link.id).catch(() => null)
        dropPairingLink()
        if (value) { take(value); return }
      }
      dropPairingLink()
      setProblem(reason)
    })
  }, [take])
  useEffect(() => { join() }, [join])

  // ── Finding it in the installed app ────────────────────────────────────────────────────────────
  const looking = installed && !status && !state.hasLink
  useEffect(() => {
    if (!looking) return
    const controller = new AbortController()
    const look = () => {
      if (document.hidden) return
      pairingApi.current(controller.signal).then((value) => {
        if (value && !dismissed.has(value.id)) take(value)
      }, (error: unknown) => { if (pairingFailure(error) === 'offline') setOffline(true) })
    }
    look()
    const timer = window.setInterval(look, 4_000)
    document.addEventListener('visibilitychange', look)
    window.addEventListener('pageshow', look)
    return () => {
      controller.abort()
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', look)
      window.removeEventListener('pageshow', look)
    }
  }, [looking, take])

  // The app claims with its own key, each time it opens the pairing: a repeat gives back the notification settings.
  const claimed = useRef<string | null>(null)
  useEffect(() => {
    if (!installed || !status || isTerminal(status) || status.state === 'waiting_phone' || claimed.current === status.id) return
    claimed.current = status.id
    dispatch({ type: 'claiming' })
    pairingApi.claim(status.id).then((value) => {
      setOffline(false)
      dispatch({ type: 'claimed', value })
    }, (error: unknown) => {
      dispatch({ type: 'claim_failed' })
      const reason = lost(error)
      if (reason === 'offline') claimed.current = null
      else setProblem(reason)
    })
  }, [installed, status, lost])

  // ── Following the server ───────────────────────────────────────────────────────────────────────
  const following = status !== null && !isTerminal(status) && !endedBy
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
      if (reason !== 'offline' && reason !== 'out_of_order' && reason !== 'not_joined' && !['not_found', 'expired', 'cancelled', 'attempts_exhausted'].includes(reason)) setProblem(reason)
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
    const element = video.current
    if (!element) return
    stopCamera()
    const abort = new AbortController()
    const id = ++runs.current
    setOpening(true)
    setFacing(side)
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
  }, [sample, stopCamera, giveUp])

  // Off for good once nothing more is read: verified, or ended.
  const reads = status !== null && RUNNING.includes(status.state) && !endedBy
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

  useWakeLock(installed && (CAMERA_PHASES.includes(phase) || phase === 'finish'))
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

  const switchAccount = useMutation({
    mutationFn: () => signOutEverywhere(signOutSteps(queryClient)),
    onSuccess: () => {
      queryClient.clear()
      window.location.replace(`/login?redirect=${encodeURIComponent(PAIRING_PATH)}`)
    },
  })

  const close = () => {
    if (problem === 'wrong_account') dropPairingLink()
    if (status) dismissed.add(status.id)
    stopCamera()
    onClose()
  }

  // ── What the page shows ────────────────────────────────────────────────────────────────────────
  if (phase === 'idle' && !problem) return <>{children}</>
  const ios = here.os === 'ios' || here.os === 'ipados'
  // One video element in one place for the whole pairing: the sampler draws from it, and moving it would end the stream.
  const shown = state.camera === 'on' && CAMERA_PHASES.includes(phase)
  const camera = (
    <div className={shown ? 'flex items-center gap-3' : 'pointer-events-none absolute size-px overflow-hidden opacity-0'}>
      <video ref={video} muted playsInline aria-hidden="true" className="h-24 w-32 shrink-0 rounded-lg bg-black object-cover" />
      {shown ? <p className="text-[13px] leading-[1.5] text-pretty text-ink-3">카메라에 보이는 모습이에요. 색만 읽고 저장하지 않아요.</p> : null}
    </div>
  )

  let body: ReactNode
  if (problem === 'wrong_account' && phase === 'join') {
    body = <WrongAccount switching={switchAccount.isPending} failed={switchAccount.isError} onSwitch={() => switchAccount.mutate()} onClose={close} />
  } else if (problem && phase !== 'complete' && !['cancelled', 'failed', 'expired'].includes(phase)) {
    const said = phoneFailure(problem)
    const again = problem === 'offline' || problem === 'limit' || problem === 'unavailable' || problem === 'unknown'
    body = (
      <Step title={said.title} text={said.text}>
        <div className="flex flex-col gap-2">
          {again && phase === 'join' ? <Button size="lg" className="w-full" onClick={join}>다시 시도</Button> : null}
          <Button size="lg" className="w-full" variant={again && phase === 'join' ? 'outline' : 'default'} onClick={close}>확인</Button>
        </div>
      </Step>
    )
  } else if (phase === 'join' || phase === 'open_or_claim') {
    body = <Step title={phase === 'join' ? '컴퓨터와 연결하고 있어요' : '등록을 이어받고 있어요'} text="잠시 기다리세요." wait />
  } else if (phase === 'install_app') {
    body = <InstallStep here={here} status={status!} />
  } else if (CAMERA_PHASES.includes(phase)) {
    body = (
      <CameraStep
        phase={phase} status={status!} camera={state.camera} decode={state.decode} aim={aim} ios={ios}
        facing={facing} opening={opening}
        onCamera={(side) => void turnOn(side)}
        onCancel={() => cancel.mutate()} cancelling={cancel.isPending}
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
      {camera}
      {body}
    </section>
  )
}

function Step({ title, text, wait, done, warn, children }: { title: string; text: ReactNode; wait?: boolean; done?: boolean; warn?: boolean; children?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null)
  // Each new step is said once, from its heading; nothing else on the page speaks.
  useEffect(() => { heading.current?.focus({ preventScroll: true }) }, [title])
  return (
    <div className="flex flex-col gap-4 break-keep">
      <div className="flex flex-col gap-1.5">
        <h2 ref={heading} tabIndex={-1} className={`flex items-center gap-2 text-lg leading-[1.35] font-semibold tracking-[-0.01em] text-pretty outline-none ${warn ? 'text-warn-text' : 'text-ink'}`}>
          {wait ? <Spinner className="size-4" /> : done ? <CheckIcon aria-hidden="true" className="size-5 text-ok-text" /> : null}
          {title}
        </h2>
        <div className="text-sm leading-[1.6] text-pretty text-ink-2">{text}</div>
      </div>
      {children}
    </div>
  )
}

function InstallStep({ here, status }: { here: ReturnType<typeof thisBrowser>; status: PairingStatus }) {
  const offered = useSyncExternalStore(subscribeInstall, installOffered)
  const installedNow = useSyncExternalStore(subscribeInstall, justInstalled)
  const ios = here.os === 'ios' || here.os === 'ipados'
  const elsewhere = here.inApp ? openLink(here.os, ios ? 'safari' : 'chrome', window.location.origin, 'devices') : null
  if (status.state !== 'install') {
    return <Step title="앱에서 이어서 하고 있어요" text="홈 화면의 WorkPass에서 안내를 따르세요. 이 창은 닫아도 돼요." done />
  }
  return (
    <Step
      title="WorkPass 앱을 설치하세요"
      text="승인 기기는 홈 화면에 추가한 WorkPass 앱으로 등록해요. 컴퓨터 화면은 그대로 두세요."
    >
      {installedNow ? (
        <p role="status" className="rounded-lg bg-ok-soft px-3.5 py-3 text-sm text-pretty text-ok-text">설치했어요. 홈 화면의 WorkPass 아이콘을 눌러 여세요.</p>
      ) : offered ? (
        <Button size="lg" className="w-full" onClick={() => void promptInstall()}>설치</Button>
      ) : (
        <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm text-pretty text-ink-2">
          {installSteps(here, navigator.userAgent).map((step) => <li key={step}>{step}</li>)}
          <li>홈 화면에 생긴 WorkPass 아이콘을 눌러 여세요.</li>
        </ol>
      )}
      {elsewhere ? <Button size="lg" variant="outline" className="w-full" asChild><a href={elsewhere}>{ios ? 'Safari' : 'Chrome'}에서 열기</a></Button> : null}
      <div className="rounded-lg bg-tint px-3.5 py-3 text-[13px] leading-[1.55] text-pretty text-ink-2">
        {ios
          ? '설치가 끝나도 앱이 저절로 열리지 않아요. 홈 화면의 WorkPass 아이콘을 직접 누르세요. 앱은 Safari와 따로 로그인할 수 있어서, 한 번 더 로그인해야 할 수도 있어요. 컴퓨터와 같은 계정으로 로그인하세요.'
          : '앱을 열면 등록이 저절로 이어져요. 로그인하라고 나오면 컴퓨터와 같은 계정으로 로그인하세요.'}
      </div>
    </Step>
  )
}

function CameraStep({ phase, status, camera, decode, aim, ios, facing, opening, onCamera, onCancel, cancelling }: {
  phase: PhonePhase; status: PairingStatus; camera: 'off' | 'on' | CameraFailure; decode: DecodeProgress; aim: Aim; ios: boolean
  facing: CameraFacing; opening: boolean
  onCamera(side: CameraFacing): void; onCancel(): void; cancelling: boolean
}) {
  const front = facing === 'user'
  const place = front ? '휴대폰 화면을 컴퓨터 쪽으로 돌려 앞면 카메라를' : '휴대폰 화면이 나를 보게 들고 뒷면 카메라를'
  // After a slip or a missed round the step starts over with why, as its heading, on this phone as on the computer.
  const again = (phase === 'enable_camera' || phase === 'align') && status.attempt > 1 && status.reason ? RETRY[status.reason] : null
  let title: string, text: ReactNode
  if (phase === 'enable_camera') {
    const failed = camera !== 'off' && camera !== 'on' ? cameraText(camera, ios) : null
    title = failed?.title ?? again?.title ?? '카메라를 켜세요'
    text = failed?.text ?? (again ? `${again.text} 카메라를 다시 켜세요.` : '컴퓨터 화면의 틀에 휴대폰 카메라를 대서 색상을 읽어요. 사진이나 영상은 저장하지 않아요.')
  } else if (phase === 'align') {
    title = '화면의 틀에 뒷면 카메라를 대세요'
    text = aim === 'close' ? '좋아요. 그대로 두세요.'
      : aim === 'far' ? '조금 더 가까이 대거나 카메라를 초록색 안쪽으로 옮기세요. 카메라가 화면에 닿아도 괜찮아요.'
        : `${place} ${status.phone && outlineFor(status.phone).lens && !front ? '컴퓨터 화면의 휴대폰 그림에 있는 동그라미에 붙이세요.' : '컴퓨터 화면의 초록색 틀 안에 붙이세요.'}`
    if (front) title = '화면의 틀에 앞면 카메라를 대세요'
    if (again) {
      title = again.title
      if (aim === 'none') text = again.text
    }
  } else if (phase === 'await_colours') {
    title = '그대로 들고 계세요'
    text = '곧 컴퓨터 화면의 색상이 바뀌어요. 휴대폰을 움직이지 마세요.'
  } else if (phase === 'calibrate') {
    title = '색상 맞추는 중'
    text = '컴퓨터 화면의 색상을 이 카메라에 맞추고 있어요. 움직이지 마세요.'
  } else {
    title = '확인 코드를 받는 중'
    text = '바뀌는 색상으로 코드를 받고 있어요. 다 받을 때까지 그대로 두세요.'
  }
  return (
    <Step title={title} text={text} warn={again !== null && phase === 'align'}>
      {phase === 'enable_camera' ? (
        <div className="flex flex-col gap-2">
          {/* The browser asks for the camera only from this tap. */}
          <Button size="lg" className="w-full" disabled={opening} onClick={() => onCamera(camera === 'no_camera' && !front ? 'user' : facing)}>
            {opening ? <Spinner data-icon="inline-start" /> : <CameraIcon data-icon="inline-start" />}
            {camera === 'no_camera' && !front ? '앞면 카메라로 하기' : camera === 'off' ? '카메라 켜기' : '카메라 다시 켜기'}
          </Button>
          {front ? (
            <Button size="lg" variant="outline" className="w-full" disabled={opening} onClick={() => onCamera('environment')}>뒷면 카메라로 하기</Button>
          ) : null}
        </div>
      ) : null}
      <Rounds status={status} phase={phase} decode={decode} />
      {phase === 'align' && !front ? (
        <Button variant="link" size="sm" className="w-fit px-0 text-ink-2" onClick={() => onCamera('user')}>뒷면 카메라가 안 되면 앞면 카메라로 하기</Button>
      ) : null}
      <Button variant="outline" size="lg" className="w-full" disabled={cancelling} onClick={onCancel}>
        {cancelling ? <Spinner data-icon="inline-start" /> : null}등록 취소
      </Button>
    </Step>
  )
}

/**
 * The QR code was opened on a phone signed in to someone else's account, or to another of the person's own. The link
 * is kept in this tab, so signing in again with the right account carries on where it was.
 */
function WrongAccount({ switching, failed, onSwitch, onClose }: { switching: boolean; failed: boolean; onSwitch(): void; onClose(): void }) {
  const account = useQuery(sessionQuery).data?.user
  const said = phoneFailure('wrong_account')
  return (
    <Step title={said.title} text={said.text}>
      {account ? (
        <dl className="grid grid-cols-[auto_1fr] items-baseline gap-x-3 rounded-lg bg-tint px-3.5 py-3 text-[13px]">
          <dt className="text-ink-2">지금 계정</dt>
          <dd className="min-w-0 font-medium wrap-anywhere text-ink">{account.email}</dd>
        </dl>
      ) : null}
      <p className="text-[13px] leading-[1.55] text-pretty text-ink-2">이 휴대폰에서 지금 계정만 로그아웃돼요. 컴퓨터와 같은 계정으로 다시 로그인하면 등록이 이어져요.</p>
      {failed ? <FieldError>로그아웃하지 못했어요. 다시 누르세요.</FieldError> : null}
      <div className="flex flex-col gap-2">
        <Button size="lg" className="w-full" disabled={switching} onClick={onSwitch}>
          {switching ? <Spinner data-icon="inline-start" /> : null}로그아웃하고 계정 바꾸기
        </Button>
        <Button size="lg" variant="outline" className="w-full" disabled={switching} onClick={onClose}>이 계정으로 계속 쓰기</Button>
      </div>
    </Step>
  )
}

/** Both rounds: what this phone has read of each, colour by colour. */
function Rounds({ status, phase, decode }: { status: PairingStatus; phase: PhonePhase; decode: DecodeProgress }) {
  const rows = [1, 2].map((round) => {
    const done = status.state === 'verified' || status.round > round
    const now = !done && status.round === round && (phase === 'await_colours' || phase === 'calibrate' || phase === 'read_colours')
    const symbols = done ? DATA_FRAMES : now && (decode.phase === 'reading' || decode.phase === 'calibrated') ? decode.symbols : 0
    const label = done ? '맞았어요'
      : !now ? '기다리는 중'
        : phase === 'await_colours' ? '곧 시작해요'
          : phase === 'calibrate' ? '색상 맞추는 중'
            : `${DATA_FRAMES}개 중 ${symbols}개 받음`
    return { round, done, now, symbols, label }
  })
  return (
    <div className="flex flex-col gap-3 rounded-lg border px-4 py-3.5">
      {rows.map(({ round, done, now, symbols, label }) => (
        <div key={round} className="flex flex-col gap-1.5">
          <div className="flex items-baseline justify-between gap-3 text-[13px]">
            <span className={now || done ? 'font-medium text-ink' : 'text-ink-3'}>{round === 1 ? '첫 번째 확인 코드' : '두 번째 확인 코드'}</span>
            <span className={done ? 'text-ok-text' : 'text-ink-2'}>{label}</span>
          </div>
          <div aria-hidden="true" className="flex gap-0.5">
            {Array.from({ length: DATA_FRAMES }, (_, index) => (
              <span key={index} className={`h-1 flex-1 rounded-full ${index < symbols ? (done ? 'bg-ok' : 'bg-ink') : 'bg-tint'}`} />
            ))}
          </div>
        </div>
      ))}
      {attemptsLeft(status.attempt, PAIRING_ATTEMPTS) ? <p className="text-[12px] text-warn-text">{attemptsLeft(status.attempt, PAIRING_ATTEMPTS)}</p> : null}
    </div>
  )
}

function FinishStep({ status, notifications, onDone }: {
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
  return (
    <section aria-labelledby="pair-from-computer" className="flex flex-col gap-2 rounded-lg border px-4 py-4 break-keep">
      <h2 id="pair-from-computer" className="text-md font-semibold tracking-[-0.01em] text-ink">승인 기기 등록은 컴퓨터에서 시작해요</h2>
      <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px] text-pretty text-ink-2">
        <li>컴퓨터에서 WorkPass에 로그인하고 보안 &gt; 승인 기기를 여세요.</li>
        <li>‘내 기기 등록하기’를 누르고, 나온 QR 코드를 이 휴대폰 카메라로 찍으세요.</li>
        <li>휴대폰과 컴퓨터 화면의 안내를 따르세요.</li>
      </ol>
      {installed ? <p className="text-[13px] text-ink-3">컴퓨터에서 시작했다면 이 화면에 저절로 나와요.</p> : null}
    </section>
  )
}
