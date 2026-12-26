import { useQuery } from '@tanstack/react-query'
import { CheckIcon, MinusIcon, PlusIcon } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import { Button } from '@/components/ui/button'
import { DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { sessionQuery } from '@/lib/queries'
import { PHONE_PATH } from '@/features/install/phone-page'
import { PAIRING_ATTEMPTS, pairingQrUrl, type PairingStatus, type Round } from '@/lib/pairing/api'
import { useDisplay } from '@/lib/pairing/display'
import { outlineFor, outlinePlacement, type PairingOutline } from '@/lib/pairing/outline'
import type { PcPhase } from '@/lib/pairing/state'
import { ENDED, RETRY, attemptsLeft, minutesLeft, pcFailure } from './messages'
import { ALIGNMENT, TOTAL_FRAMES, type Ended, type Problem, type StagedStatus } from './pc-shared'
import { PhoneSilhouette } from './phone-silhouette'
import { useWakeLock } from './wake-lock'

// ── The window: waiting for the app ───────────────────────────────────────────────────────────────

export function Popup({ status, qr, ended, problem, busy, onCancel, onAgain, onClose }: {
  status: PairingStatus | null; qr: string | null; ended: Ended | null; problem: Problem | null
  busy: 'starting' | 'cancelling' | null
  onCancel(): void; onAgain(): void; onClose(): void
}) {
  const account = useQuery(sessionQuery).data?.user.email
  const remaining = useMinutesLeft(status)

  if (problem) {
    const said = pcFailure(problem.reason)
    return (
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{said.title}</DialogTitle>
          <DialogDescription>{said.text}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
          {problem.reason === 'live_pairing' || problem.reason === 'computer_only' || problem.reason === 'device_limit' ? null : (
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

  if (!status) {
    return (
      <DialogContent className="sm:max-w-md" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>내 휴대폰 등록하기</DialogTitle>
        </DialogHeader>
        <p role="status" className="flex items-center gap-2 text-sm text-ink-2"><Spinner />준비하고 있어요.</p>
      </DialogContent>
    )
  }

  if (status.mode === 'qr') {
    return <QrWindow status={status} qr={qr} account={account} remaining={remaining} busy={busy} onCancel={onCancel} onAgain={onAgain} />
  }

  return (
    <DialogContent className="gap-0 sm:max-w-md">
      <div className="flex flex-col items-center gap-5 pt-6 pb-8 text-center break-keep">
        <img src="/icon-192.png" alt="" className="size-20 rounded-[22%] border" />
        <div className="flex flex-col gap-2">
          <DialogTitle className="text-xl leading-[1.35] text-balance">휴대폰에서 WorkPass 앱을 여세요</DialogTitle>
          <DialogDescription className="text-[15px] leading-[1.6] text-pretty">
            {account ? <><span className="font-medium wrap-anywhere text-ink">{account}</span> 계정으로 로그인돼 있으면 등록이 바로 이어져요.</> : '이 컴퓨터와 같은 계정으로 로그인돼 있으면 등록이 바로 이어져요.'}
          </DialogDescription>
        </div>
        <p role="status" className="flex items-center gap-2 text-[13px] text-ink-3"><Spinner className="size-3.5" />앱이 열리기를 기다리고 있어요</p>
      </div>
      <div className="flex items-center gap-5 border-t py-5">
        <div className="shrink-0 rounded-md border bg-white p-2">
          <QRCodeSVG value={new URL(PHONE_PATH, window.location.origin).href} size={92} level="M" aria-label="앱 설치 방법을 여는 QR 코드" role="img" />
        </div>
        <div className="flex min-w-0 flex-col gap-1 break-keep">
          <p className="text-sm font-medium text-ink">아직 앱이 없나요?</p>
          <p className="text-[13px] leading-[1.55] text-pretty text-ink-2">휴대폰 카메라로 찍으면 설치 방법이 나와요. 앱이 있으면 찍지 않아도 돼요.</p>
        </div>
      </div>
      <DialogFooter className="items-center justify-between">
        <span className="text-[13px] text-ink-3">{remaining !== null ? `${remaining}분 안에 마치세요` : null}</span>
        <Button variant="outline" disabled={busy !== null} onClick={onCancel}>
          {busy === 'cancelling' ? <Spinner data-icon="inline-start" /> : null}등록 취소
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}

/**
 * A pairing in QR mode: the code to scan, and once the phone has taken it, what is left for the person to do on the phone.
 * The code is white with its own margin in either colour scheme: a scanner needs dark on light.
 */
function QrWindow({ status, qr, account, remaining, busy, onCancel, onAgain }: {
  status: PairingStatus; qr: string | null; account: string | undefined; remaining: number | null
  busy: 'starting' | 'cancelling' | null; onCancel(): void; onAgain(): void
}) {
  const taken = status.state !== 'waiting_phone'
  return (
    <DialogContent className="gap-0 sm:max-w-md">
      <div className="flex flex-col items-center gap-5 pt-2 pb-6 text-center break-keep">
        <div className="flex flex-col gap-2">
          <DialogTitle className="text-xl leading-[1.35] text-balance">{taken ? '휴대폰에서 알림을 허용해 주세요' : '휴대폰으로 QR 코드를 스캔하세요'}</DialogTitle>
          <DialogDescription className="text-[15px] leading-[1.6] text-pretty">
            {taken ? '휴대폰 화면의 안내에 따라 알림을 허용하고 등록을 마치세요. 마치면 이 창이 저절로 바뀌어요.'
              : account ? <><span className="font-medium wrap-anywhere text-ink">{account}</span> 계정으로 로그인한 휴대폰이어야 해요.</> : '이 컴퓨터와 같은 계정으로 로그인한 휴대폰이어야 해요.'}
          </DialogDescription>
        </div>
        {taken ? <p role="status" className="flex items-center gap-2 text-[13px] text-ink-3"><Spinner className="size-3.5" />휴대폰에서 등록을 마치기를 기다리고 있어요</p> : qr ? (
          <>
            <div className="rounded-lg border bg-white p-5">
              <QRCodeSVG value={pairingQrUrl(window.location.origin, status.id, qr)} size={232} level="M" marginSize={0} bgColor="#ffffff" fgColor="#000000" role="img" aria-label="승인 기기 등록용 QR 코드" />
            </div>
            <ul className="flex flex-col gap-2 text-left text-[13px] leading-[1.55] text-pretty text-ink-2">
              <li>WorkPass 앱을 열고 ‘QR 코드 스캔’을 누른 뒤 이 코드를 비추세요.</li>
              <li>안드로이드 휴대폰은 카메라로 바로 스캔해도 돼요.</li>
              <li>앱이 없다면 휴대폰 카메라로 스캔하세요. 설치 방법이 나와요.</li>
            </ul>
            <p role="status" className="flex items-center gap-2 text-[13px] text-ink-3"><Spinner className="size-3.5" />스캔하기를 기다리고 있어요</p>
          </>
        ) : (
          <>
            <p className="text-[15px] leading-[1.6] text-pretty text-ink-2">QR 코드를 불러오지 못했어요. 새로 시작하면 다시 보여 드려요.</p>
            <Button disabled={busy !== null} onClick={onAgain}>새로 시작</Button>
          </>
        )}
      </div>
      <DialogFooter className="items-center justify-between">
        <span className="text-[13px] text-ink-3">{remaining !== null ? `${taken ? Math.min(2, remaining) : remaining}분 안에 마치세요` : null}</span>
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
/** The phone is drawn this much over its real size, so that one held a little off still has colour under its lens. */
const ROOM = 1.15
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
  // Matched by hand at the real size, or the phone could not be laid over it.
  const outline = outlineFor(status.phone, frozen ? held * ROOM : sizing ? live : live * ROOM)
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
  const step = status.state === 'position' ? 'place' : status.state === 'verified' ? 'finish' : 'send'
  const heading = ended === 'complete' ? '휴대폰을 승인 기기로 등록했어요'
    : ended ? ENDED[ended].pc.title
      : again ? again.title
        : step === 'place' ? '휴대폰을 틀에 대세요'
          : step === 'send' ? '코드를 보내는 중이에요'
            : '휴대폰에서 마무리하세요'
  const text = ended === 'complete' ? '이제 다른 곳에서 로그인할 때 그 휴대폰에서 승인해요. 휴대폰을 떼도 돼요.'
    : ended ? ENDED[ended].pc.text
      : again ? again.text
        : step === 'place' ? '휴대폰 화면이 나를 보게 들고, 뒷면 카메라를 동그라미에 붙이세요.'
          : step === 'send' ? '끝날 때까지 휴대폰을 움직이지 마세요.'
            : '코드가 맞았어요. 휴대폰을 떼고 이름과 알림을 정하세요.'
  const left = ended ? null : attemptsLeft(status.attempt, PAIRING_ATTEMPTS)
  const playingNow = status.state === 'ready' || status.state === 'reading'

  const matching = !ended && !frozen && sizing
  const guess = display.source === 'guess'
  const panel = (
    <section className={`flex flex-col break-keep ${layout.compact ? 'gap-5' : 'gap-7'}`}>
      <div className={`flex flex-col ${layout.compact ? 'gap-2' : 'gap-3'}`}>
        <DialogPrimitive.Title className={`${layout.compact ? 'text-[20px]' : 'text-[26px]'} leading-[1.3] font-semibold tracking-[-0.02em] text-balance ${again ? 'text-[#f3d28b]' : ''}`}>{heading}</DialogPrimitive.Title>
        <p id="pairing-stage-text" className={`${layout.compact ? 'text-[14px]' : 'text-[15px]'} leading-[1.6] text-pretty text-white/60`}>{text}</p>
        {left ? <p className="text-[13px] text-[#f3d28b]">{left}</p> : null}
      </div>
      {!ended && step === 'send' ? <Sending round={status.round} sent={sent} /> : null}
      {matching ? <SizeHelp onStep={(by) => display.measure(Math.max(1.5, live * by))} onDone={() => setSizing(false)} /> : null}
      {ended ? (
        <div className="flex gap-2">
          {ended === 'complete' ? <Button onClick={onClose}>확인</Button> : (
            <>
              <Button variant="outline" onClick={onClose}>닫기</Button>
              <Button onClick={onAgain}>새로 시작</Button>
            </>
          )}
        </div>
      ) : null}
    </section>
  )
  // Set in from the left by their own padding, so their words stand under the heading's.
  const quiet = 'text-white/55 hover:text-white'
  const tools = ended ? null : (
    <div className="flex flex-col gap-1.5 break-keep">
      {step === 'place' && guess && !frozen && !sizing ? <p className="text-[13px] leading-[1.55] text-pretty text-white/45">틀이 휴대폰과 크기가 다르면 맞춰 주세요.</p> : null}
      <div className="-ml-3 flex flex-wrap items-center">
        {playingNow ? <Button variant="ghost" size="sm" className={quiet} disabled={busy !== null} onClick={onRetry}>다시 맞추기</Button> : null}
        {step === 'place' && !frozen && !sizing ? <Button variant="ghost" size="sm" className={guess ? 'text-white' : quiet} onClick={() => setSizing(true)}>크기 맞추기</Button> : null}
        {/* Not while colours play: going full screen moves the outline under the phone. */}
        {display.sample.fullscreen ? (
          <Button variant="ghost" size="sm" className={quiet} onClick={() => void document.exitFullscreen().catch(() => undefined)}>전체 화면 끝내기</Button>
        ) : step === 'place' && placement.suggestFullscreen && document.fullscreenEnabled && !sizing && !frozen ? (
          <Button variant="ghost" size="sm" className={quiet} onClick={() => void document.documentElement.requestFullscreen().catch(() => undefined)}>전체 화면</Button>
        ) : null}
        <Button variant="ghost" size="sm" className={quiet} disabled={busy !== null} onClick={onCancel}>
          {busy === 'cancelling' ? <Spinner data-icon="inline-start" /> : null}등록 취소
        </Button>
      </div>
    </div>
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
          {layout.overlay ? null : (
            // What to do in the middle; the small controls out of the way at the bottom.
            <div className="flex h-full shrink-0 flex-col pt-6 pb-5" style={{ width: layout.panel }}>
              <div className="flex-1" />
              {panel}
              <div className="flex flex-1 items-end">{tools}</div>
            </div>
          )}
          {/* The phone, a little over its real size. Its top, with the lens, is always in view; only its bottom may run off. */}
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
        {layout.overlay ? <div className="absolute bottom-6 left-6 flex flex-col gap-3 rounded-xl bg-[#0b0b0d]/90 p-4" style={{ width: layout.panel }}>{panel}{tools}</div> : null}
        <p className="sr-only" aria-live="polite">{heading}</p>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

/** Matching the size by hand: the handle on the phone's edge does it, these two finish it. */
function SizeHelp({ onStep, onDone }: { onStep(by: number): void; onDone(): void }) {
  return (
    <div className="flex flex-col gap-3">
      <p className="text-[14px] leading-[1.6] text-pretty text-white/80">휴대폰을 틀에 겹쳐 대고, 틀 오른쪽 가장자리를 끌어서 같은 크기로 맞추세요.</p>
      <div className="flex items-center gap-2">
        <Button variant="outline" size="icon-sm" aria-label="틀을 조금 작게" onClick={() => onStep(0.99)}><MinusIcon /></Button>
        <Button variant="outline" size="icon-sm" aria-label="틀을 조금 크게" onClick={() => onStep(1.01)}><PlusIcon /></Button>
        <Button size="sm" onClick={onDone}>완료</Button>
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

/** How far the two codes have gone out: one thin line in two halves, filled at an even pace. */
function Sending({ round, sent }: { round: Round['round']; sent: number | null }) {
  return (
    <div aria-hidden="true" data-slot="pairing-sending" className="flex gap-1.5">
      {[1, 2].map((part) => {
        const filled = part < round ? 1 : part === round && sent !== null ? Math.min(sent / TOTAL_FRAMES, 1) : 0
        return (
          <span key={part} className="h-[3px] flex-1 overflow-hidden rounded-full bg-white/15">
            <span className="block size-full origin-left rounded-full bg-white transition-transform duration-[370ms] ease-linear motion-reduce:transition-none" style={{ transform: `scaleX(${filled})` }} />
          </span>
        )
      })}
    </div>
  )
}
