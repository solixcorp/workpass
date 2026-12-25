import { useQuery } from '@tanstack/react-query'
import { CheckIcon, MaximizeIcon, MinimizeIcon, MinusIcon, PlusIcon } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { useEffect, useState, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { loginConfigQuery } from '@/lib/fingerprint'
import { PAIRING_ATTEMPTS, type PairingStatus } from '@/lib/pairing/api'
import { iphoneFrameKey } from '@/lib/pairing/iphone-frames'
import { pairingLink } from '@/lib/pairing/link'
import { useDisplay } from '@/lib/pairing/display'
import { outlineFor, type PairingOutline } from '@/lib/pairing/outline'
import type { PcPhase } from '@/lib/pairing/state'
import { IPHONE_NAMES } from '../../../../../src/users/device-model'
import { ENDED, RETRY, minutesLeft, pcFailure } from './messages'
import { ALIGNMENT, TOTAL_FRAMES, type Ended, type Problem, type StagedStatus } from './pc-shared'
import { PhoneSilhouette } from './phone-silhouette'
import { useWakeLock } from './wake-lock'

const CHOSEN_KEY = 'workpass.pairing-iphone'
/** Not a model: the plain outline, for an iPhone whose model is not in the list. */
const UNLISTED = 'iPhone'
const FRAMED_IPHONES = IPHONE_NAMES.filter((name) => iphoneFrameKey(name))

function readChosen(): string | undefined {
  try { return localStorage.getItem(CHOSEN_KEY) ?? undefined } catch { return undefined }
}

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

export function Stage({ status, phase, ended, settled, field, sent, busy, onRetry, onCancel, onAgain, onClose }: {
  status: StagedStatus; phase: PcPhase; ended: Ended | null; settled: boolean
  field: { colour: string; fadeMs: number }; sent: number | null; busy: 'starting' | 'cancelling' | null
  onRetry(): void; onCancel(): void; onAgain(): void; onClose(): void
}) {
  const phone = status.phone
  const ios = phone.os === 'ios'
  const display = useDisplay()
  const [chosen, setChosen] = useState(() => readChosen())
  const framed = ios && FRAMED_IPHONES.includes(phone.model)
  const model = ios ? (chosen && (chosen === UNLISTED || FRAMED_IPHONES.includes(chosen)) ? chosen : framed ? phone.model : undefined) : undefined
  const frozen = phase === 'start_round' || phase === 'playing' || phase === 'waiting_for_read'
    || (status.state === 'position' && field.colour !== ALIGNMENT) || (ended !== null && !settled)
  const [held, setHeld] = useState(display.pxPerMm)
  if (!frozen && held !== display.pxPerMm) setHeld(display.pxPerMm)
  const scale = frozen ? held : display.pxPerMm
  const outline = outlineFor(phone, scale)
  const showField = !ended || !settled
  // Placing ends once the phone is aligned. Back in `position` after a missed round, it starts again only when the
  // alignment colour is back, after the last played colour has been held: one change to the field, not two.
  const aligned = status.state !== 'position' || field.colour !== ALIGNMENT
  useWakeLock(!ended)

  const [full, setFull] = useState(() => document.fullscreenElement !== null)
  useEffect(() => {
    const change = () => setFull(document.fullscreenElement !== null)
    document.addEventListener('fullscreenchange', change)
    return () => {
      document.removeEventListener('fullscreenchange', change)
      if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined)
    }
  }, [])

  const step = ended ? null : status.state === 'position' ? 1 : status.state === 'verified' ? 3 : 2
  const heading = ended === 'complete' ? '휴대폰을 승인 기기로 등록했어요'
    : ended ? ENDED[ended].pc.title
      : step === 1 ? '휴대폰을 틀에 대세요'
        : step === 2 ? '휴대폰을 그대로 대고 계세요'
          : '휴대폰에서 등록을 마치세요'
  const text = ended === 'complete' ? '이제 다른 곳에서 로그인할 때 그 휴대폰에서 승인해요. 휴대폰을 떼도 돼요.'
    : ended ? ENDED[ended].pc.text
      : step === 1 ? '휴대폰 화면이 나를 보게 들고, 뒷면 카메라를 틀 안에 붙이세요. 휴대폰에서 카메라를 켜면 저절로 시작해요.'
        : step === 2 ? '색상이 바뀌면서 휴대폰으로 확인 코드를 보내요. 다 맞을 때까지 움직이지 마세요.'
          : '두 코드가 모두 맞았어요. 휴대폰을 떼고 휴대폰 화면에서 이름과 알림을 정하면 등록이 끝나요.'

  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Content
        aria-describedby="pairing-stage-text"
        onEscapeKeyDown={(event) => {
          // Pressing Escape by accident must not throw away a reading in progress; an ended stage closes.
          if (!ended) event.preventDefault()
        }}
        onPointerDownOutside={(event) => event.preventDefault()}
        className="fixed inset-0 z-50 flex flex-col overflow-hidden bg-[#0b0b0d] text-[#ededf0] outline-none [color-scheme:dark]"
      >
        <div className="flex min-h-0 flex-1 items-center justify-center gap-x-16 gap-y-8 overflow-auto px-8 py-8 max-lg:flex-col-reverse max-lg:justify-end">
          <section className="flex w-80 max-w-full shrink-0 flex-col gap-6 break-keep">
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-3">
                {step ? <span aria-hidden="true" className="flex size-7 shrink-0 items-center justify-center rounded-full border border-white/45 text-[13px] font-medium">{step}</span> : null}
                <DialogPrimitive.Title className="text-lg leading-[1.35] font-semibold tracking-[-0.01em] text-pretty">{heading}</DialogPrimitive.Title>
              </div>
              <p id="pairing-stage-text" className="text-[14px] leading-[1.6] text-pretty text-white/70">{text}</p>
              {!ended && ios && !model && status.state === 'position' ? (
                <p className="text-[14px] leading-[1.6] text-pretty text-white/70">아래에서 iPhone 기종을 고르면 틀이 휴대폰과 같은 모양이 돼요.</p>
              ) : null}
              {!ended && status.state === 'position' && status.reason && status.attempt > 1 ? (
                <p className="text-[14px] leading-[1.6] text-pretty text-[#f3d28b]">{RETRY[status.reason]}</p>
              ) : null}
            </div>
            {ended ? null : <Progress status={status} phase={phase} sent={sent} />}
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

          <div className="relative flex shrink-0 items-center justify-center">
            {showField ? (
              <PhoneSilhouette outline={outline} colour={field.colour} fadeMs={field.fadeMs} covered={aligned}>
                {aligned ? null : <LensRing outline={outline} />}
                {aligned ? null : (
                  // Below the middle, well away from where the lens goes: the camera reads the colour, never this.
                  <p className="pointer-events-none absolute inset-x-[14%] top-[52%] text-center text-[17px] leading-[1.45] font-semibold text-pretty break-keep text-white [text-shadow:0_1px_2px_rgb(0_0_0/0.25)]">
                    여기에 휴대폰 뒷면 카메라를 붙이세요
                  </p>
                )}
              </PhoneSilhouette>
            ) : (
              <EmptyOutline outline={outline} done={ended === 'complete'} />
            )}
            {showField && !aligned ? <LensHint outline={outline} /> : null}
          </div>
        </div>

        {ended ? null : (
          <footer className="flex flex-wrap items-center gap-x-8 gap-y-3 border-t border-white/10 px-8 py-4">
            <Button variant="outline" disabled={busy !== null} onClick={onCancel}>
              {busy === 'cancelling' ? <Spinner data-icon="inline-start" /> : null}취소
            </Button>
            {status.state === 'ready' || status.state === 'reading' ? (
              <Button variant="outline" disabled={busy !== null} onClick={onRetry}>다시 맞추기</Button>
            ) : null}
            <SizeControl scale={scale} frozen={frozen} onChange={display.measure} />
            {ios ? (
              <ModelControl
                value={model} frozen={frozen}
                onChange={(value) => {
                  setChosen(value)
                  try { localStorage.setItem(CHOSEN_KEY, value) } catch { /* Kept for this window only. */ }
                }}
              />
            ) : null}
            <span className="flex-1" />
            {document.fullscreenEnabled ? (
              <Button variant="ghost" onClick={() => void (full ? document.exitFullscreen() : document.documentElement.requestFullscreen()).catch(() => undefined)}>
                {full ? <MinimizeIcon data-icon="inline-start" /> : <MaximizeIcon data-icon="inline-start" />}
                {full ? '전체 화면 끝내기' : '전체 화면'}
              </Button>
            ) : null}
          </footer>
        )}
        <p className="sr-only" aria-live="polite">{heading}</p>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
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

/** Where the rear lens goes, also said beside the outline at its height. */
function LensHint({ outline }: { outline: PairingOutline }) {
  const lens = outline.lens
  if (!lens) {
    return <p className="absolute top-full mt-4 w-max max-w-64 text-center text-[13px] text-white/60">카메라를 틀 위쪽 가운데쯤에 대세요</p>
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
      className="flex shrink-0 items-center justify-center border border-white/25"
      style={{ width: outline.widthPx, height: outline.heightPx, borderRadius: outline.radiusPx }}
    >
      {done ? <CheckIcon aria-hidden="true" className="size-10 text-white/80" /> : null}
    </div>
  )
}

/** Both rounds, each as the colours this computer has sent of it and whether the phone read it. */
function Progress({ status, phase, sent }: { status: PairingStatus; phase: PcPhase; sent: number | null }) {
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
    <div className="flex flex-col gap-3.5">
      <ol className="flex flex-col gap-3.5">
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
      <p className="text-[12px] text-white/50">{`${PAIRING_ATTEMPTS}번 중 ${status.attempt}번째 시도`}</p>
    </div>
  )
}

function SizeControl({ scale, frozen, onChange }: { scale: number; frozen: boolean; onChange(value: number): void }) {
  const step = (by: number) => onChange(Math.round((scale + by) * 100) / 100)
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <label htmlFor="pairing-size" className="text-[13px] text-white/75">틀 크기</label>
      <div className="flex items-center gap-1.5">
        <Button variant="ghost" size="icon-sm" aria-label="틀 작게" disabled={frozen || scale <= 0.3} onClick={() => step(-0.02)}><MinusIcon /></Button>
        <input
          id="pairing-size" type="range" min={0.3} max={12} step={0.01} value={scale} disabled={frozen}
          aria-describedby="pairing-size-hint"
          aria-valuetext={`${scale.toFixed(2)} px/mm`}
          className="pairing-range w-44 disabled:opacity-40"
          onChange={(event) => onChange(Number(event.target.value))}
        />
        <Button variant="ghost" size="icon-sm" aria-label="틀 크게" disabled={frozen || scale >= 12} onClick={() => step(0.02)}><PlusIcon /></Button>
      </div>
      <span id="pairing-size-hint" className="text-[12px] text-white/50">
        {frozen ? '색상을 보내는 동안에는 그대로 둬요' : '휴대폰을 대 보고 같은 크기로 맞추세요'}
      </span>
    </div>
  )
}

function ModelControl({ value, frozen, onChange }: { value: string | undefined; frozen: boolean; onChange(value: string): void }) {
  return (
    <div className="flex items-center gap-3">
      <label htmlFor="pairing-model" className="text-[13px] text-white/75">iPhone 기종</label>
      <Select value={value} onValueChange={onChange} disabled={frozen}>
        <SelectTrigger id="pairing-model" size="sm" className="w-44 border-white/20 bg-white/5 text-white">
          <SelectValue placeholder="기종을 고르세요" />
        </SelectTrigger>
        <SelectContent>
          <SelectGroup>
            {FRAMED_IPHONES.map((name) => <SelectItem key={name} value={name}>{name}</SelectItem>)}
            <SelectItem value={UNLISTED}>목록에 없어요</SelectItem>
          </SelectGroup>
        </SelectContent>
      </Select>
    </div>
  )
}
