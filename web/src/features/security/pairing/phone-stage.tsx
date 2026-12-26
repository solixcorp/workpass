import { Dialog as DialogPrimitive } from 'radix-ui'
import { useEffect, type ComponentProps, type RefObject } from 'react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { PAIRING_ATTEMPTS, type PairingStatus } from '@/lib/pairing/api'
import type { CameraFacing, CameraFailure } from '@/lib/pairing/camera'
import { PAIRING_PALETTE } from '@/lib/pairing/colours'
import { outlineFor } from '@/lib/pairing/outline'
import type { PhonePhase } from '@/lib/pairing/state'
import type { Lit } from './lit'
import { attemptsLeft, cameraText, RETRY } from './messages'
import { css, DATA_FRAMES } from './pc-shared'

export type Aim = 'none' | 'far' | 'close'

const RING: Record<Aim, string> = { none: 'ring-white/25', far: 'ring-[#f3d28b]', close: 'ring-[#a6dca0]' }

/**
 * Everything the phone does with its camera, on one black screen: turning it on, finding the place, and reading. While
 * it reads there is one sentence, and each colour lights a step along the sides as it is read: the first code climbs
 * the left side, the second comes down the right. A step is small and only ever lights up, so nothing here flashes.
 */
export function PhoneStage({ video, phase, status, camera, aim, ios, facing, opening, lit, offline, cancelling, onCamera, onCancel }: {
  video: RefObject<HTMLVideoElement | null>
  phase: PhonePhase; status: PairingStatus; camera: 'off' | 'on' | CameraFailure; aim: Aim; ios: boolean
  facing: CameraFacing; opening: boolean; lit: Lit; offline: boolean; cancelling: boolean
  onCamera(side: CameraFacing): void; onCancel(): void
}) {
  // The strip around the clock takes its colour from the page.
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

  const placing = phase === 'align', turningOn = phase === 'enable_camera'
  const reading = !placing && !turningOn
  const front = facing === 'user'
  // After a slip or a missed round placing starts over with why, as its heading, on this phone as on the computer.
  const again = !reading && status.attempt > 1 && status.reason ? RETRY[status.reason] : null
  const failed = turningOn && camera !== 'off' && camera !== 'on' ? cameraText(camera, ios) : null
  let title = '코드를 받는 중이에요…', text = ''
  const fresh = status.state === 'waiting_phone'
  if (turningOn) {
    title = failed?.title ?? again?.title ?? (fresh ? '이 휴대폰을 등록할까요?' : '카메라를 켜세요')
    text = failed?.text ?? (again ? '카메라를 다시 켜세요.' : fresh ? '컴퓨터에서 승인 기기 등록을 시작했어요. 카메라로 컴퓨터 화면의 색상만 읽고, 사진이나 영상은 저장하지 않아요.' : '컴퓨터 화면의 색상만 읽어요. 사진이나 영상은 저장하지 않아요.')
  } else if (placing) {
    title = again && aim === 'none' ? again.title : aim === 'close' ? '좋아요, 그대로 계세요' : aim === 'far' ? '조금 더 가까이 대세요'
      : front ? '앞면 카메라를 틀에 붙이세요' : '뒷면 카메라를 틀에 붙이세요'
    text = aim === 'close' ? '' : aim === 'far' ? '화면에 닿아도 괜찮아요.'
      : again ? again.text : front ? '휴대폰 화면을 컴퓨터 쪽으로 돌려서 대세요.' : status.phone && outlineFor(status.phone).lens ? '컴퓨터 화면의 동그라미에 대면 저절로 시작해요.' : '컴퓨터 화면의 초록색에 대면 저절로 시작해요.'
  }
  const left = reading ? null : attemptsLeft(status.attempt, PAIRING_ATTEMPTS)
  const useFront = camera === 'no_camera' && !front

  return (
    <DialogPrimitive.Root open>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Content
          aria-describedby={undefined}
          onEscapeKeyDown={(event) => event.preventDefault()}
          className="fixed inset-0 z-50 flex flex-col items-center overflow-y-auto bg-black px-8 pt-14 pb-[max(1.25rem,env(safe-area-inset-bottom))] text-center break-keep text-white outline-none select-none [color-scheme:dark]"
        >
          {/* One video element for the whole pairing, never moved or hidden: the sampler draws from it, and Safari may
              stop a picture that is out of sight. While reading, the black sheet lies over it. */}
          <div className="flex w-full flex-1 flex-col items-center justify-center gap-8 py-6">
            <div className={turningOn ? 'pointer-events-none absolute size-px overflow-hidden opacity-0' : `size-52 shrink-0 overflow-hidden rounded-full ring-2 ring-offset-4 ring-offset-black ${RING[aim]}`}>
              <video ref={video} muted playsInline aria-hidden="true" className="size-full bg-black object-cover" />
            </div>
            {reading ? null : (
              <div className="flex min-h-24 max-w-80 flex-col gap-2">
                <DialogPrimitive.Title className={`text-[22px] leading-[1.35] font-semibold tracking-[-0.015em] text-balance ${again && (turningOn || aim === 'none') ? 'text-[#f3d28b]' : ''}`}>{title}</DialogPrimitive.Title>
                {text ? <p className="text-[15px] leading-[1.6] text-pretty text-white/60">{text}</p> : null}
                {left ? <p className="text-[13px] text-[#f3d28b]">{left}</p> : null}
                {offline ? <p role="status" className="text-[13px] text-[#f3d28b]">인터넷 연결이 끊겼어요. 연결되면 이어서 해요.</p> : null}
              </div>
            )}
          </div>
          {reading ? (
            <div className="absolute inset-0 flex items-center justify-center bg-black px-12">
              <Side code={lit.codes[0]} className="left-2 flex-col-reverse" />
              <Side code={lit.codes[1]} className="right-2 flex-col" />
              <DialogPrimitive.Title className="text-[19px] leading-[1.5] font-medium tracking-[-0.01em] text-balance">
                {offline ? '인터넷 연결이 끊겼어요' : title}
              </DialogPrimitive.Title>
            </div>
          ) : null}
          <div className="relative flex w-full max-w-80 flex-col items-center gap-1">
            {/* The browser asks for the camera only from this tap. */}
            {turningOn ? (
              <Button size="lg" className="mb-1 h-12 w-full text-[16px]" disabled={opening} onClick={() => onCamera(useFront ? 'user' : facing)}>
                {opening ? <Spinner data-icon="inline-start" /> : null}
                {useFront ? '앞면 카메라로 하기' : camera === 'off' ? (fresh ? '카메라 켜고 시작하기' : '카메라 켜기') : '카메라 다시 켜기'}
              </Button>
            ) : null}
            {!reading && front ? <Quiet disabled={opening} onClick={() => onCamera('environment')}>뒷면 카메라로 하기</Quiet>
              : placing ? <Quiet disabled={opening} onClick={() => onCamera('user')}>앞면 카메라로 하기</Quiet> : null}
            <Quiet disabled={cancelling} onClick={onCancel}>{cancelling ? '취소하는 중' : fresh ? '나중에' : '등록 취소'}</Quiet>
          </div>
          <p className="sr-only" aria-live="polite">{title}</p>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

export function Quiet(props: ComponentProps<'button'>) {
  return <button type="button" {...props} className="h-11 rounded-full px-5 text-[14px] text-white/50 outline-none focus-visible:ring-2 focus-visible:ring-white/60 disabled:opacity-50" />
}

/** Clear of the rounded corners at either end. */
function Side({ code, className }: { code: readonly number[]; className: string }) {
  return (
    <div aria-hidden="true" data-slot="pairing-side" className={`absolute inset-y-14 flex w-2.5 gap-1 ${className}`}>
      {Array.from({ length: DATA_FRAMES }, (_, index) => {
        const colour = PAIRING_PALETTE[code[index] ?? -1]
        return <span key={index} data-lit={colour ? '' : undefined} className="min-h-0 flex-1 rounded-[3px] bg-white/8" style={colour ? { backgroundColor: css(colour) } : undefined} />
      })}
    </div>
  )
}
