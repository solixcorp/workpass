import { useEffect, useRef } from 'react'
import { cn } from 'cn'

/** The mark's squares, as [column, row] on its 4 × 4 grid (components/brand-mark.tsx). */
const SQUARES = [[1, 0], [0, 1], [1, 1], [2, 2], [3, 2], [2, 3]] as const
const PITCH = 13
const PER_SQUARE = 20
const SIZE = 4 * PER_SQUARE * PITCH
/** Seconds for one swell to follow the one before it. */
const PERIOD = 9
/** The movement is slow enough that more frames would not show. */
const FRAME_MS = 1000 / 30

/** The mark as a halftone: small squares on one grid, growing and shrinking in a wave that runs through all of it. */
function draw(canvas: HTMLCanvasElement, seconds: number): void {
  const context = canvas.getContext('2d')
  if (!context) return
  const scale = Math.min(window.devicePixelRatio || 1, 2)
  if (canvas.width !== SIZE * scale) canvas.width = canvas.height = SIZE * scale
  context.setTransform(scale, 0, 0, scale, 0, 0)
  context.clearRect(0, 0, SIZE, SIZE)
  // The ink is the element's colour, so the theme stays in the style sheet.
  context.fillStyle = getComputedStyle(canvas).color
  const phase = (seconds / PERIOD) * 2 * Math.PI
  for (const [column, row] of SQUARES) {
    for (let j = 0; j < PER_SQUARE; j += 1) {
      for (let i = 0; i < PER_SQUARE; i += 1) {
        const x = column * PER_SQUARE + i
        const y = row * PER_SQUARE + j
        const bend = 1.6 * Math.sin((x - y) * 0.055 + phase * 0.35)
        const side = 1.5 + 3 * (1 + Math.sin((x + y) * 0.17 + bend + 0.4 - phase))
        context.fillRect((x + 0.5) * PITCH - side / 2, (y + 0.5) * PITCH - side / 2, side, side)
      }
    }
  }
}

/**
 * Behind the sign-in card, centred on it: the mark in dots, with a slow wave going through them. Decoration
 * only. It stands still for people who asked for less motion, and there is none of it on a phone.
 */
export function AuthBackdrop({ arrives }: { arrives: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const canvas = ref.current
    if (!canvas) return
    const wide = window.matchMedia('(min-width: 768px)')
    const still = window.matchMedia('(prefers-reduced-motion: reduce)')
    const dark = window.matchMedia('(prefers-color-scheme: dark)')
    let request = 0
    let last = 0
    const frame = (now: number) => {
      request = requestAnimationFrame(frame)
      if (now - last < FRAME_MS - 2) return
      last = now
      // Page time, not time since mounting: another part of the sign-in drawing the card goes on where this was.
      draw(canvas, now / 1000)
    }
    const run = () => {
      cancelAnimationFrame(request)
      if (!wide.matches) return
      if (still.matches) draw(canvas, 0)
      else request = requestAnimationFrame(frame)
    }
    run()
    const queries = [wide, still, dark]
    queries.forEach((query) => query.addEventListener('change', run))
    return () => {
      cancelAnimationFrame(request)
      queries.forEach((query) => query.removeEventListener('change', run))
    }
  }, [])
  return (
    <div aria-hidden="true" className="pointer-events-none absolute inset-0 -z-10 hidden overflow-hidden md:block">
      <canvas ref={ref} width={SIZE} height={SIZE} style={{ width: SIZE, height: SIZE }} className={cn('auth-backdrop', arrives && 'auth-backdrop-in')} />
    </div>
  )
}
