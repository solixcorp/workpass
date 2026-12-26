import { useQuery } from '@tanstack/react-query'
import { CheckIcon, MaximizeIcon, MinimizeIcon, MinusIcon, PlusIcon } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { loginConfigQuery } from '@/lib/fingerprint'
import { PAIRING_ATTEMPTS, type PairingStatus } from '@/lib/pairing/api'
import { pairingLink } from '@/lib/pairing/link'
import { useDisplay } from '@/lib/pairing/display'
import { outlineFor, outlinePlacement, type PairingOutline } from '@/lib/pairing/outline'
import type { PcPhase } from '@/lib/pairing/state'
import { ENDED, RETRY, attemptsLeft, minutesLeft, pcFailure } from './messages'
import { ALIGNMENT, TOTAL_FRAMES, type Ended, type Problem, type StagedStatus } from './pc-shared'
import { PhoneSilhouette } from './phone-silhouette'
import { useWakeLock } from './wake-lock'

// ── The window: QR code and installing ────────────────────────────────────────────────────────────

export function Popup({ status, keyValue, phase, ended, problem, busy, onCancel, onAgain, onReplace, onClose }: {
  status: PairingStatus | null; keyValue: string | null; phase: PcPhase; ended: Ended | null; problem: Problem | null
  busy: 'starting' | 'cancelling' | null
  onCancel(): void; onAgain(): void; onReplace(live: PairingStatus): void; onClose(): void
}) {
  const organization = useQuery(loginConfigQuery).data?.organization.name
  const account = organization ? `${organization} 계정` : 'WorkPass 계정'
  const remaining = useMinutesLeft(status)

  if (problem) {
    const said = pcFailure(problem.reason)
    const lost = problem.reason === 'live_pairing' && problem.live
    return (
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{lost ? '전에 시작한 등록이 남아 있어요' : said.title}</DialogTitle>
          <DialogDescription>{lost ? '이 창을 닫아서 QR 코드가 사라졌어요. 남은 등록을 취소하고 새로 시작하세요.' : said.text}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
          {lost ? (
            <Button disabled={busy !== null} onClick={() => onReplace(problem.live!)}>
              {busy ? <Spinner data-icon="inline-start" /> : null}취소하고 새로 시작
            </Button>
          ) : problem.reason === 'live_pairing' || problem.reason === 'computer_only' || problem.reason === 'device_limit' ? null : (
            <Button disabled={busy !== null} onClick={onAgain}>{problem.reason === 'mfa_required' ? '다시 확인하기' : '다시 시작'}</Button>
          )}
        </DialogFooter>
      </DialogContent>
    )
  }

  if (ended) {
    const said = ended === 'complete' ? { title: '휴대폰을 승인 기기로 등록했어요', text: '이제 다른 곳에서 로그인할 때 그 휴대폰에서 승인해요.' } : ENDED[ended].pc
    return (
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{said.title}</DialogTitle>
          <DialogDescription>{said.text}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          {ended === 'complete' ? <Button onClick={onClose}>확인</Button> : (
            <>
              <Button variant="outline" onClick={onClose}>닫기</Button>
              <Button onClick={onAgain}>새로 시작</Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    )
  }

  if (!status || phase === 'idle') {
    return (
      <DialogContent className="sm:max-w-md" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>내 휴대폰 등록하기</DialogTitle>
        </DialogHeader>
        <p role="status" className="flex items-center gap-2 text-sm text-ink-2"><Spinner />준비하고 있어요.</p>
      </DialogContent>
    )
  }

  const joined = phase !== 'scan_qr'
  const steps: Array<{ text: ReactNode; done: boolean; now: boolean }> = [
    { text: '휴대폰 카메라로 QR 코드를 찍으세요.', done: joined, now: !joined },
    { text: `휴대폰에서 ${account}으로 로그인하세요.`, done: joined, now: !joined },
    { text: '휴대폰에 WorkPass 앱을 설치하고 홈 화면의 아이콘으로 여세요.', done: false, now: joined },
    { text: '이 컴퓨터 화면에 휴대폰 모양의 틀이 나오면 휴대폰을 대세요.', done: false, now: false },
  ]
  return (
    <DialogContent className="sm:max-w-lg">
      <DialogHeader>
        <DialogTitle>내 휴대폰 등록하기</DialogTitle>
        <DialogDescription>휴대폰과 이 컴퓨터를 함께 써서 등록해요. 휴대폰을 옆에 두세요.</DialogDescription>
      </DialogHeader>
      <div className="flex flex-wrap items-start gap-x-6 gap-y-4">
        {joined || !keyValue ? null : (
          <div className="rounded-md border bg-white p-3">
            <QRCodeSVG value={pairingLink({ id: status.id, key: keyValue })} size={152} level="M" aria-label="휴대폰으로 찍을 QR 코드" role="img" />
          </div>
        )}
        <ol className="flex min-w-0 flex-1 basis-56 flex-col gap-2.5 text-sm text-pretty break-keep">
          {steps.map((step, index) => (
            <li key={index} className={`flex gap-2.5 ${step.now ? 'text-ink' : step.done ? 'text-ink-3' : 'text-ink-2'}`}>
              <span aria-hidden="true" className={`mt-px flex size-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold ${step.done ? 'bg-ok-soft text-ok-text' : step.now ? 'bg-ink text-background' : 'bg-tint text-ink-2'}`}>
                {step.done ? <CheckIcon className="size-3" /> : index + 1}
              </span>
              <span className={step.now ? 'font-medium' : undefined}>{step.text}{step.done ? <span className="sr-only"> 마쳤어요.</span> : null}</span>
            </li>
          ))}
        </ol>
      </div>
      <div role="status" className="rounded-lg bg-tint px-3.5 py-3 text-[13px] leading-[1.55] text-pretty break-keep text-ink-2">
        {joined ? (
          <>
            <p className="font-medium text-ink">휴대폰에서 로그인했어요. 이제 휴대폰에서 앱을 설치하고 여세요.</p>
            <p>앱이 열리면 이 화면이 저절로 바뀌어요. iPhone은 홈 화면의 앱에서 한 번 더 로그인해야 할 수 있어요.</p>
          </>
        ) : (
          <p className="flex items-center gap-2 font-medium text-ink"><Spinner className="size-3.5" />먼저 휴대폰에서 {account}으로 로그인하세요</p>
        )}
      </div>
      <DialogFooter className="justify-between">
        <span className="text-[13px] text-ink-3">{remaining !== null ? `${remaining}분 안에 마치세요` : null}</span>
        <Button variant="outline" disabled={busy !== null} onClick={onCancel}>
          {busy === 'cancelling' ? <Spinner data-icon="inline-start" /> : null}등록 취소
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}

/** Whole minutes left, counted from when the status arrived (the server's clock is not this one's). */
function useMinutesLeft(status: PairingStatus | null): number | null {
  const [left, setLeft] = useState<number | null>(null)
  useEffect(() => {
    if (!status) return
    const at = performance.now()
    const tick = () => setLeft(minutesLeft(status, at, performance.now()))
    const first = window.setTimeout(tick, 0)
    const timer = window.setInterval(tick, 15_000)
    return () => { window.clearTimeout(first); window.clearInterval(timer) }
  }, [status])
  return status ? left : null
}

// ── The stage ───────────────────────────────────────────────────────────────────────────────────

/** Room kept around the phone: above it, and to the right of it for the handle and the lens line. */
const EDGE = 24
const SIDE_GAP = 48
const PANEL = { wide: 340, compact: 236 }
const LENS_LINE = 136

type Layout = { compact: boolean; panel: number; overlay: boolean; lensLine: boolean }

/** The phone first: the panel takes what is left beside it, narrower before it ever moves the phone or covers its top. */
function layoutFor(phoneWidth: number, width: number): Layout {
  const spare = width - phoneWidth - 2 * EDGE - SIDE_GAP - 28
  const lensLine = spare - LENS_LINE >= PANEL.wide
  const room = lensLine ? spare - LENS_LINE : spare
  if (room >= PANEL.wide) return { compact: false, panel: PANEL.wide, overlay: false, lensLine }
  if (room >= PANEL.compact) return { compact: true, panel: Math.min(room, 300), overlay: false, lensLine: false }
  // A tablet's outline on a small window: the panel sits over the lower left, far from the lens at the top right.
  return { compact: true, panel: Math.min(PANEL.compact, width - 2 * EDGE), overlay: true, lensLine: false }
}

function useWindowSize() {
  const [size, setSize] = useState(() => ({ width: window.innerWidth, height: window.innerHeight }))
  useEffect(() => {
    const update = () => setSize((previous) => previous.width === window.innerWidth && previous.height === window.innerHeight
      ? previous : { width: window.innerWidth, height: window.innerHeight })
    window.addEventListener('resize', update)
    document.addEventListener('fullscreenchange', update)
    return () => { window.removeEventListener('resize', update); document.removeEventListener('fullscreenchange', update) }
  }, [])
  return size
}

export function Stage({ status, phase, ended, settled, field, sent, busy, onRetry, onCancel, onAgain, onClose }: {
  status: StagedStatus; phase: PcPhase; ended: Ended | null; settled: boolean
  field: { colour: string; fadeMs: number }; sent: number | null; busy: 'starting' | 'cancelling' | null
  onRetry(): void; onCancel(): void; onAgain(): void; onClose(): void
}) {
  const display = useDisplay()
  const frozen = phase === 'start_round' || phase === 'playing' || phase === 'waiting_for_read'
    || (status.state === 'position' && field.colour !== ALIGNMENT) || (ended !== null && !settled)
  // While the size is matched by hand, the drawn size follows the drag and is saved when it is let go.
  const [sizing, setSizing] = useState(false)
  const [dragged, setDragged] = useState<number | null>(null)
  const [held, setHeld] = useState(display.pxPerMm)
  const live = dragged ?? display.pxPerMm
  if (!frozen && held !== live) setHeld(live)
  const outline = outlineFor(status.phone, frozen ? held : live)
  if (frozen && sizing) setSizing(false)

  const windowSize = useWindowSize()
  const layout = layoutFor(outline.widthPx, windowSize.width)
  const placement = outlinePlacement(outline, { width: windowSize.width, height: windowSize.height - 2 * EDGE, fullscreen: display.sample.fullscreen })
  const showField = !ended || !settled
  // Placing ends once the phone is aligned. Back in `position` after a missed round, it starts again only when the
  // alignment colour is back, after the last played colour has been held: one change to the field, not two.
  const aligned = status.state !== 'position' || field.colour !== ALIGNMENT
  useWakeLock(!ended)

  useEffect(() => () => {
    if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined)
  }, [])

  const again = !ended && status.state === 'position' && status.attempt > 1 && status.reason ? RETRY[status.reason] : null
  const step = ended ? null : status.state === 'position' ? 1 : status.state === 'verified' ? 3 : 2
  const heading = ended === 'complete' ? '휴대폰을 승인 기기로 등록했어요'
    : ended ? ENDED[ended].pc.title
      : again ? again.title
        : step === 1 ? '휴대폰을 틀에 대세요'
          : step === 2 ? '휴대폰을 그대로 대고 계세요'
            : '휴대폰에서 등록을 마치세요'
  const text = ended === 'complete' ? '이제 다른 곳에서 로그인할 때 그 휴대폰에서 승인해요. 휴대폰을 떼도 돼요.'
    : ended ? ENDED[ended].pc.text
      : again ? again.text
        : step === 1 ? '휴대폰 화면이 나를 보게 들고, 뒷면 카메라를 동그라미에 붙이세요. 휴대폰에서 카메라를 켜면 저절로 시작해요.'
          : step === 2 ? '색상이 바뀌면서 휴대폰으로 확인 코드를 보내요. 다 맞을 때까지 움직이지 마세요.'
            : '두 코드가 모두 맞았어요. 휴대폰을 떼고 휴대폰 화면에서 이름과 알림을 정하면 등록이 끝나요.'
  const left = ended ? null : attemptsLeft(status.attempt, PAIRING_ATTEMPTS)
  const playingNow = status.state === 'ready' || status.state === 'reading'

  const panel = (
    <section
      className={`flex flex-col break-keep ${layout.compact ? 'gap-4' : 'gap-6'} ${layout.overlay ? 'rounded-xl bg-[#0b0b0d]/90 p-4' : ''}`}
      style={{ width: layout.panel }}
    >
      <div className={`flex flex-col ${layout.compact ? 'gap-2' : 'gap-3'}`}>
        <div className="flex items-start gap-3">
          {step && !layout.compact ? <span aria-hidden="true" className="mt-px flex size-7 shrink-0 items-center justify-center rounded-full border border-white/45 text-[13px] font-medium">{step}</span> : null}
          <DialogPrimitive.Title className={`${layout.compact ? 'text-[17px]' : 'text-xl'} leading-[1.35] font-semibold tracking-[-0.01em] text-pretty ${again ? 'text-[#f3d28b]' : ''}`}>{heading}</DialogPrimitive.Title>
        </div>
        <p id="pairing-stage-text" className={`${layout.compact ? 'text-[13px]' : 'text-[14px]'} leading-[1.6] text-pretty text-white/70`}>{text}</p>
      </div>
      {ended ? null : <Progress status={status} phase={phase} sent={sent} compact={layout.compact} />}
      {left ? <p className="text-[13px] text-[#f3d28b]">{left}</p> : null}
      {ended ? (
        <div className="flex gap-2">
          {ended === 'complete' ? <Button onClick={onClose}>확인</Button> : (
            <>
              <Button variant="outline" onClick={onClose}>닫기</Button>
              <Button onClick={onAgain}>새로 시작</Button>
            </>
          )}
        </div>
      ) : (
        <>
          {!frozen && (sizing || display.source === 'guess') ? (
            <SizeHelp
              sizing={sizing} guess={display.source === 'guess'} compact={layout.compact}
              onStart={() => setSizing(true)}
              onStep={(by) => display.measure(Math.max(1.5, live * by))}
              onDone={() => setSizing(false)}
            />
          ) : null}
          {/* Not while colours play: going full screen moves the outline under the phone. */}
          {placement.suggestFullscreen && document.fullscreenEnabled && !sizing && !frozen ? (
            <div className="flex flex-col gap-2">
              <p className="text-[13px] leading-[1.55] text-pretty text-white/60">창이 낮아서 휴대폰 아래쪽이 잘렸어요. 위쪽 카메라 자리는 그대로라 등록할 수 있어요.</p>
              <Button variant="outline" className="w-fit" onClick={() => void document.documentElement.requestFullscreen().catch(() => undefined)}>
                <MaximizeIcon data-icon="inline-start" />전체 화면으로 보기
              </Button>
            </div>
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            {playingNow ? <Button variant="outline" disabled={busy !== null} onClick={onRetry}>다시 맞추기</Button> : null}
            <Button variant={playingNow ? 'ghost' : 'outline'} disabled={busy !== null} onClick={onCancel}>
              {busy === 'cancelling' ? <Spinner data-icon="inline-start" /> : null}등록 취소
            </Button>
            {!frozen && !sizing && display.source !== 'guess' ? (
              <Button variant="ghost" className="text-white/70" onClick={() => setSizing(true)}>크기 맞추기</Button>
            ) : null}
            {display.sample.fullscreen ? (
              <Button variant="ghost" className="text-white/70" onClick={() => void document.exitFullscreen().catch(() => undefined)}>
                <MinimizeIcon data-icon="inline-start" />전체 화면 끝내기
              </Button>
            ) : null}
          </div>
        </>
      )}
    </section>
  )

  const phoneTop = EDGE + placement.top
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Content
        aria-describedby="pairing-stage-text"
        onEscapeKeyDown={(event) => {
          // Pressing Escape by accident must not throw away a reading in progress; an ended stage closes.
          if (!ended) event.preventDefault()
        }}
        onPointerDownOutside={(event) => event.preventDefault()}
        className="fixed inset-0 z-50 overflow-hidden bg-[#0b0b0d] text-[#ededf0] outline-none [color-scheme:dark]"
      >
        <div className="flex h-full items-start justify-center" style={{ gap: layout.overlay ? 0 : SIDE_GAP, paddingInline: EDGE }}>
          {layout.overlay ? null : <div className="flex h-full shrink-0 items-center py-6">{panel}</div>}
          {/* The phone at its real size. Its top, with the lens, is always in view; only its bottom may run off. */}
          <div className="relative shrink-0" style={{ marginTop: phoneTop, width: outline.widthPx }}>
            {showField ? (
              <PhoneSilhouette outline={outline} colour={field.colour} fadeMs={field.fadeMs} covered={aligned}>
                {aligned ? null : <LensRing outline={outline} />}
                {aligned ? null : (
                  // Below the middle, well away from where the lens goes: the camera reads the colour, never this.
                  <p
                    className="pointer-events-none absolute inset-x-[14%] text-center text-[17px] leading-[1.45] font-semibold text-pretty break-keep text-white [text-shadow:0_1px_2px_rgb(0_0_0/0.25)]"
                    style={{ top: Math.min(outline.heightPx * 0.52, placement.visibleHeight - 96) }}
                  >
                    여기에 휴대폰 뒷면 카메라를 붙이세요
                  </p>
                )}
              </PhoneSilhouette>
            ) : (
              <EmptyOutline outline={outline} done={ended === 'complete'} />
            )}
            {showField && !aligned && layout.lensLine ? <LensHint outline={outline} /> : null}
            {sizing && !frozen ? (
              <SizeHandle
                outline={outline} visibleHeight={placement.visibleHeight}
                onDrag={(pxPerMm) => setDragged(pxPerMm)}
                onRelease={(pxPerMm) => { display.measure(pxPerMm); setDragged(null) }}
              />
            ) : null}
          </div>
        </div>
        {layout.overlay ? <div className="absolute bottom-6 left-6">{panel}</div> : null}
        <p className="sr-only" aria-live="polite">{heading}</p>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

/** Matching the size by hand, for a screen whose size is only guessed, or on request. */
function SizeHelp({ sizing, guess, compact, onStart, onStep, onDone }: {
  sizing: boolean; guess: boolean; compact: boolean
  onStart(): void; onStep(by: number): void; onDone(): void
}) {
  if (!sizing) {
    return (
      <div className="flex flex-col gap-2">
        <p className="text-[13px] leading-[1.55] text-pretty text-white/70">이 화면의 크기를 몰라서 틀이 휴대폰과 다를 수 있어요.</p>
        <Button variant="outline" className="w-fit" onClick={onStart}>크기 맞추기</Button>
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-2.5 rounded-lg border border-white/15 px-3.5 py-3">
      <p className={`${compact ? 'text-[13px]' : 'text-[14px]'} leading-[1.55] text-pretty text-white/80`}>
        휴대폰을 틀에 겹쳐 대고, 틀 오른쪽 가장자리를 끌어서 같은 크기로 맞추세요.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="icon-sm" aria-label="틀을 조금 작게" onClick={() => onStep(0.99)}><MinusIcon /></Button>
        <Button variant="outline" size="icon-sm" aria-label="틀을 조금 크게" onClick={() => onStep(1.01)}><PlusIcon /></Button>
        <Button size="sm" onClick={onDone}>{guess ? '다 맞췄어요' : '완료'}</Button>
      </div>
    </div>
  )
}

/**
 * The right edge of the phone, to drag until the outline is as wide as the phone held against it. At the middle of the
 * part in view, outside the colour. Arrow keys step it as the buttons do.
 */
function SizeHandle({ outline, visibleHeight, onDrag, onRelease }: {
  outline: PairingOutline; visibleHeight: number; onDrag(pxPerMm: number): void; onRelease(pxPerMm: number): void
}) {
  const start = useRef<{ x: number; width: number } | null>(null)
  const latest = useRef(outline.widthPx / outline.widthMm)
  const perMm = outline.widthPx / outline.widthMm
  const toScale = (width: number) => Math.max(1.5, Math.min(10, width / outline.widthMm))
  const down = (event: PointerEvent<HTMLButtonElement>) => {
    event.currentTarget.setPointerCapture(event.pointerId)
    start.current = { x: event.clientX, width: outline.widthPx }
  }
  const move = (event: PointerEvent<HTMLButtonElement>) => {
    if (!start.current) return
    // The outline grows from its left edge, so the edge follows the pointer.
    latest.current = toScale(start.current.width + event.clientX - start.current.x)
    onDrag(latest.current)
  }
  const up = () => {
    if (!start.current) return
    start.current = null
    onRelease(latest.current)
  }
  const key = (event: KeyboardEvent<HTMLButtonElement>) => {
    const by = event.key === 'ArrowRight' || event.key === 'ArrowUp' ? 1.01 : event.key === 'ArrowLeft' || event.key === 'ArrowDown' ? 0.99 : 0
    if (!by) return
    event.preventDefault()
    onRelease(toScale(outline.widthPx * (event.shiftKey ? by ** 5 : by)))
  }
  return (
    <button
      type="button" role="slider"
      aria-label="틀 크기" aria-valuemin={1.5} aria-valuemax={10} aria-valuenow={Math.round(perMm * 100) / 100}
      aria-valuetext={`휴대폰 너비 ${Math.round(outline.widthPx)}픽셀`}
      autoFocus
      onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={up} onKeyDown={key}
      className="absolute flex w-7 cursor-ew-resize touch-none items-center justify-center rounded-full outline-none focus-visible:ring-2 focus-visible:ring-white/70"
      style={{ left: outline.widthPx + 6, top: Math.min(visibleHeight, outline.heightPx) / 2 - 28, height: 56 }}
    >
      <span aria-hidden="true" className="h-12 w-1.5 rounded-full bg-white/80" />
    </button>
  )
}

/**
 * Where the rear lens goes: a thin ring around the spot while the phone is placed. It goes once the phone reports
 * alignment, so nothing but colour is under the lens while the code plays. The middle of the ring is colour.
 */
function LensRing({ outline }: { outline: PairingOutline }) {
  if (!outline.lens) return null
  const size = 9 * outline.widthPx / outline.widthMm
  return (
    <span
      aria-hidden="true"
      className="pointer-events-none absolute rounded-full border-[1.5px] border-white/85"
      style={{ width: size, height: size, left: outline.lens.x * outline.widthPx - size / 2, top: outline.lens.y * outline.heightPx - size / 2 }}
    />
  )
}

/** Where the rear lens goes, also said beside the outline at its height, where there is room. */
function LensHint({ outline }: { outline: PairingOutline }) {
  const lens = outline.lens
  if (!lens) {
    return <p className="absolute top-6 left-full ml-4 w-max max-w-32 text-[13px] text-white/60">카메라를 틀 위쪽 가운데쯤에 대세요</p>
  }
  const side = lens.x > 0.66 ? '오른쪽' : lens.x < 0.34 ? '왼쪽' : '가운데'
  const height = lens.y < 0.34 ? '위' : lens.y > 0.66 ? '아래' : ''
  return (
    <p
      className="absolute left-full ml-4 flex w-max -translate-y-1/2 items-center gap-2 text-[13px] text-white/70"
      style={{ top: lens.y * outline.heightPx }}
    >
      <span aria-hidden="true" className="h-px w-6 bg-white/50" />
      카메라는 {side}{height ? ` ${height}` : ''}
    </p>
  )
}

function EmptyOutline({ outline, done }: { outline: PairingOutline; done: boolean }) {
  return (
    <div
      className="flex shrink-0 items-start justify-center border border-white/25 pt-[30%]"
      style={{ width: outline.widthPx, height: outline.heightPx, borderRadius: outline.radiusPx }}
    >
      {done ? <CheckIcon aria-hidden="true" className="size-10 text-white/80" /> : null}
    </div>
  )
}

/** Both rounds, each as the colours this computer has sent of it and whether the phone read it. */
function Progress({ status, phase, sent, compact }: { status: PairingStatus; phase: PcPhase; sent: number | null; compact: boolean }) {
  const rounds = [1, 2].map((round) => {
    const done = status.state === 'verified' || status.round > round
    const now = !done && status.round === round && status.state !== 'position'
    const frames = now && sent !== null ? Math.min(sent, TOTAL_FRAMES) : done ? TOTAL_FRAMES : 0
    const label = done ? '휴대폰이 읽었어요'
      : !now ? '기다리는 중'
        : phase === 'playing' ? '색상을 보내는 중'
          : phase === 'waiting_for_read' ? '휴대폰이 확인하는 중'
            : '곧 시작해요'
    return { round, done, now, frames, label }
  })
  return (
    <ol className={`flex flex-col ${compact ? 'gap-2.5' : 'gap-3.5'}`}>
      {rounds.map(({ round, done, now, frames, label }) => (
        <li key={round} className="flex flex-col gap-1.5">
          <div className="flex items-baseline justify-between gap-3 text-[13px]">
            <span className={now || done ? 'font-medium text-white' : 'text-white/55'}>{round === 1 ? '첫 번째 확인 코드' : '두 번째 확인 코드'}</span>
            <span className={done ? 'text-[#a6dca0]' : 'text-white/60'}>{label}</span>
          </div>
          <div aria-hidden="true" className="flex gap-0.5">
            {Array.from({ length: TOTAL_FRAMES }, (_, index) => (
              <span key={index} className={`h-1 flex-1 rounded-full ${index < frames ? (done ? 'bg-[#a6dca0]' : 'bg-white/85') : 'bg-white/15'}`} />
            ))}
          </div>
        </li>
      ))}
    </ol>
  )
}
