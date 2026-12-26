import { Dialog as DialogPrimitive } from 'radix-ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { startCamera, type CameraFailure } from '@/lib/pairing/camera'
import { judgeScan, loadDecoder, readFrame } from '@/lib/pairing/qr-scan'
import { qrCameraText, SCANNED } from './messages'
import { Quiet } from './phone-stage'

/** What the server said to the code that was scanned. `retry`: nothing was decided, scan it again. */
export type QrAnswer = 'ok' | 'invalid' | 'retry'

/** The same code is not sent twice in this many milliseconds, whatever the answer. */
const AGAIN_MS = 2_500
const LOOK_MS = 120

/**
 * The phone's half of a pairing in QR mode: one black screen where the rear camera looks for the QR code on the
 * computer (docs/design/device-pairing.md). A code that is not this pairing's gets a short sentence and scanning goes on.
 * The camera starts from the tap and stops when this screen goes: a taken code, leaving, or anything else.
 */
export function QrStage({ id, again, ios, offline, cancelling, onScanned, onCancel }: {
  id: string
  /** The pairing was taken before, but this page has not got its notification settings: scan once more. */
  again: boolean
  ios: boolean
  offline: boolean
  cancelling: boolean
  onScanned(qr: string): Promise<QrAnswer>
  onCancel(): void
}) {
  const video = useRef<HTMLVideoElement>(null)
  const run = useRef<AbortController | null>(null)
  const latest = useRef({ id, onScanned })
  useEffect(() => { latest.current = { id, onScanned } }, [id, onScanned])
  const [opening, setOpening] = useState(false)
  const [failure, setFailure] = useState<CameraFailure | 'decoder' | null>(null)
  const [scanning, setScanning] = useState(false)
  const [checking, setChecking] = useState(false)
  const [note, setNote] = useState<string | null>(null)

  const stop = useCallback(() => {
    const held = run.current
    run.current = null
    held?.abort()
    setScanning(false)
  }, [])
  useEffect(() => stop, [stop])

  const turnOn = useCallback(async () => {
    const element = video.current
    if (!element) return
    stop()
    const abort = new AbortController()
    run.current = abort
    setOpening(true)
    setFailure(null)
    setNote(null)
    const decoder = loadDecoder()
    const loaded = await decoder.then((decode) => decode, () => null)
    if (abort.signal.aborted) return
    if (!loaded) { setOpening(false); setFailure('decoder'); return }
    const canvas = document.createElement('canvas')
    let busy = false, last = -Infinity, seen = '', seenAt = -Infinity
    const result = await startCamera({
      video: element, signal: abort.signal, size: { width: 960, height: 720 },
      frame: (picture, at) => {
        if (busy || at - last < LOOK_MS) return
        last = at
        let text: string | null = null
        try { text = readFrame(loaded, picture, canvas) } catch { return }
        if (!text || (text === seen && at - seenAt < AGAIN_MS)) return
        seen = text
        seenAt = at
        const judged = judgeScan(text, latest.current.id)
        if (judged.kind !== 'ours') { setNote(SCANNED[judged.kind]); return }
        busy = true
        setChecking(true)
        setNote(null)
        latest.current.onScanned(judged.qr).then((answer) => {
          if (answer === 'invalid') setNote(SCANNED.invalid)
        }, () => undefined).finally(() => {
          busy = false
          seenAt = performance.now()
          if (!abort.signal.aborted) setChecking(false)
        })
      },
      stopped: (reason) => {
        if (run.current !== abort) return
        run.current = null
        setScanning(false)
        setFailure(reason)
      },
    })
    setOpening(false)
    if (abort.signal.aborted) return
    if (!result.ok) { run.current = null; setFailure(result.reason); return }
    setScanning(true)
  }, [stop])

  const problem = failure === 'decoder'
    ? { title: 'QR 코드를 읽을 준비를 하지 못했어요', text: '인터넷 연결을 확인하고 다시 누르세요.' }
    : failure ? qrCameraText(failure, ios) : null
  const title = problem?.title ?? (checking ? '확인하고 있어요' : scanning ? 'QR 코드를 비춰 주세요' : again ? 'QR 코드를 한 번 더 스캔하세요' : '컴퓨터 화면의 QR 코드를 스캔하세요')
  const text = problem?.text ?? (scanning
    ? 'QR 코드가 네모 안에 들어오면 저절로 읽어요.'
    : again ? '알림 설정을 불러오려면 컴퓨터 화면의 QR 코드를 다시 비춰 주세요.'
      : '컴퓨터에서 승인 기기 등록을 시작했어요. 카메라는 QR 코드를 읽는 데만 쓰고, 사진이나 영상은 저장하지 않아요.')

  useEffect(() => {
    const meta = document.querySelector('meta[name="theme-color"]')
    const before = meta?.getAttribute('content')
    const root = document.documentElement
    const background = root.style.backgroundColor
    meta?.setAttribute('content', '#000000')
    root.style.backgroundColor = '#000'
    return () => {
      if (before) meta?.setAttribute('content', before)
      root.style.backgroundColor = background
    }
  }, [])

  return (
    <DialogPrimitive.Root open>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Content
          aria-describedby={undefined}
          onEscapeKeyDown={(event) => event.preventDefault()}
          className="fixed inset-0 z-50 flex flex-col items-center overflow-y-auto bg-black px-8 pt-14 pb-[max(1.25rem,env(safe-area-inset-bottom))] text-center break-keep text-white outline-none select-none [color-scheme:dark]"
        >
          <div className="flex w-full flex-1 flex-col items-center justify-center gap-8 py-6">
            {/* The picture stays in the page while it is off, so that Safari lets it start. */}
            <div className={scanning || checking ? 'aspect-square w-full max-w-72 shrink-0 overflow-hidden rounded-2xl ring-2 ring-white/40 ring-offset-4 ring-offset-black' : 'pointer-events-none absolute size-px overflow-hidden opacity-0'}>
              <video ref={video} muted playsInline aria-hidden="true" className="size-full bg-black object-cover" />
            </div>
            <div className="flex min-h-24 max-w-80 flex-col gap-2">
              <DialogPrimitive.Title className="flex items-center justify-center gap-2 text-[22px] leading-[1.35] font-semibold tracking-[-0.015em] text-balance">
                {checking ? <Spinner className="size-5" /> : null}{title}
              </DialogPrimitive.Title>
              <p className="text-[15px] leading-[1.6] text-pretty text-white/60">{text}</p>
              {note ? <p role="status" className="text-[14px] leading-[1.5] text-pretty text-[#f3d28b]">{note}</p> : null}
              {offline ? <p role="status" className="text-[13px] text-[#f3d28b]">인터넷 연결이 끊겼어요. 연결되면 이어서 해요.</p> : null}
            </div>
          </div>
          <div className="relative flex w-full max-w-80 flex-col items-center gap-1">
            {scanning ? null : (
              <Button size="lg" className="mb-1 h-12 w-full text-[16px]" disabled={opening} onClick={() => void turnOn()}>
                {opening ? <Spinner data-icon="inline-start" /> : null}
                {problem ? '다시 스캔' : 'QR 코드 스캔'}
              </Button>
            )}
            <Quiet disabled={cancelling} onClick={onCancel}>{cancelling ? '취소하는 중' : again ? '등록 취소' : '나중에'}</Quiet>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
