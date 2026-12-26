import { COLOUR_FRAME_MS, MIN_COLOUR_INTERVAL_MS, encodeColours, type ColourFrame, type Rgb } from './colours'

export type ColourPlaybackResult = 'finished' | 'busy' | 'interrupted'

export function safeField(rgb: Rgb) {
  if (rgb.some(c => !Number.isFinite(c) || c < 0 || c > 255)) return false
  const [r, g, b] = rgb.map(c => c <= 10 ? c / 3294.6 : ((c / 255 + 0.055) / 1.055) ** 2.4) as unknown as Rgb
  const luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
  return luminance >= 0.21 && luminance <= 0.28 && r < 0.8 * (r + g + b)
}

/** Use one player for the lifetime of the PC panel so consecutive rounds share the same transition limit. */
export function createColourPlayer(show: (frame: ColourFrame) => void): {
  play(code: string, signal?: AbortSignal): Promise<ColourPlaybackResult>
  /** Call after playback ends or is aborted, before changing or removing the colour field. */
  settle(): Promise<void>
} {
  let lastChange = -Infinity
  let playing = false
  return {
    async settle() {
      while (performance.now() < lastChange + COLOUR_FRAME_MS) {
        const remaining = lastChange + COLOUR_FRAME_MS - performance.now()
        await new Promise<void>((resolve) => window.setTimeout(resolve, Math.ceil(remaining)))
      }
    },
    async play(code, signal) {
      if (playing) return 'busy'
      if (signal?.aborted || document.hidden) return 'interrupted'
      const frames = encodeColours(code)
      if (frames.some(frame => !safeField(frame.colour))) return 'interrupted'
      playing = true
      let interrupted = false
      let wake: (() => void) | undefined
      const stop = () => { interrupted = true; wake?.() }
      const visibility = () => { if (document.hidden) stop() }
      const wait = (ms: number) => new Promise<void>((resolve) => {
        const timer = window.setTimeout(() => { wake = undefined; resolve() }, ms)
        wake = () => { window.clearTimeout(timer); wake = undefined; resolve() }
      })
      signal?.addEventListener('abort', stop, { once: true })
      document.addEventListener('visibilitychange', visibility)
      try {
        for (const frame of frames) {
          const earliest = lastChange + Math.max(334, MIN_COLOUR_INTERVAL_MS)
          while (!interrupted && performance.now() < earliest) await wait(Math.ceil(earliest - performance.now()))
          if (interrupted) return 'interrupted'
          lastChange = performance.now()
          show(frame)
          // Space each change from the actual paint request. A busy browser must never catch up by flashing faster.
          await wait(Math.max(COLOUR_FRAME_MS, frame.durationMs))
        }
        return interrupted ? 'interrupted' : 'finished'
      } finally {
        signal?.removeEventListener('abort', stop)
        document.removeEventListener('visibilitychange', visibility)
        playing = false
      }
    },
  }
}
