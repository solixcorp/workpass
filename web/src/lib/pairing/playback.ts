import { COLOUR_FRAME_MS, MIN_COLOUR_INTERVAL_MS, encodeColours, type ColourFrame } from './colours'

export type ColourPlaybackResult = 'finished' | 'busy' | 'interrupted'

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
      const remaining = lastChange + COLOUR_FRAME_MS - performance.now()
      if (remaining > 0) await new Promise<void>((resolve) => window.setTimeout(resolve, Math.ceil(remaining)))
    },
    async play(code, signal) {
      if (playing) return 'busy'
      if (signal?.aborted || document.hidden) return 'interrupted'
      const frames = encodeColours(code)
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
          const gap = lastChange + MIN_COLOUR_INTERVAL_MS - performance.now()
          if (gap > 0) await wait(gap)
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
