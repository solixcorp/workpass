import type { ColourSample } from './colours'

/** The alignment colour and the last colour of round one can be held indefinitely. */
export function createSlipDetector() {
  let last = -Infinity
  let since: number | null = null
  let baseline = 0

  function reset() {
    last = -Infinity
    since = null
    baseline = 0
  }

  function sample({ at, rgb }: ColourSample): boolean {
    if (!Number.isFinite(at) || at <= last) return false
    if (at - last > 250) reset()
    last = at
    const [r, g, b] = rgb
    const brightness = (r + g + b) / 3
    // Every field is a strong colour, whatever the white balance does to it, and none is red. A room, a desk or a
    // keyboard is close to grey.
    const high = Math.max(r, g, b), low = Math.min(r, g, b)
    const grey = high > 0 && (high - low) / high < 0.2
    const red = r - Math.max(g, b) > 145
    // Follow gradual exposure drift. Freeze the reference across a sudden change.
    const jump = baseline > 0 && (brightness < baseline * 0.36 || brightness > Math.max(baseline * 2.4, baseline + 105))
    if (brightness < 16 || grey || red || jump) {
      since ??= at
      return at - since >= 700
    }
    since = null
    baseline = baseline ? baseline * 0.9 + brightness * 0.1 : brightness
    return false
  }

  return { sample, reset, get pending() { return since !== null } }
}
