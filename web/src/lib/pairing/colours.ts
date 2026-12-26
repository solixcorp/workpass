import { pairingCode } from '../../../../src/mfa/pairing-contract'

export type Rgb = readonly [red: number, green: number, blue: number]
export type ColourSample = { at: number; rgb: Rgb }
export type ColourFrame = { colour: Rgb; durationMs: number; fadeMs: number; phase: 'calibration' | 'data' | 'end' }

// Linear sRGB luminance 0.219–0.246. Avoid neighbouring blue and cyan under channel clipping.
export const PAIRING_PALETTE: readonly Rgb[] = [[175, 128, 5], [40, 128, 235], [20, 153, 60], [185, 89, 212]]
export const ALIGNMENT_COLOUR: Rgb = [91, 158, 83]
export const MIN_COLOUR_INTERVAL_MS = 350
export const COLOUR_FRAME_MS = 370
const PREAMBLE = [0, 1, 2, 3, 0]
const END = [1, 2]
export const DATA_SYMBOLS = 28
export const COLOUR_PLAYBACK_MS = COLOUR_FRAME_MS * (PREAMBLE.length + DATA_SYMBOLS + END.length)

// First 20 bits of CRC-24/OPENPGP. The 44-bit word fits exactly in a JS integer.
function check(value: number) {
  let crc = 0xb704ce ^ value
  for (let i = 0; i < 24; i++) crc = ((crc << 1) ^ (crc & 0x800000 ? 0x864cfb : 0)) & 0xffffff
  return crc >>> 4
}

/** Each ternary digit selects one of the three other colours. */
export function encodeColours(code: string): ColourFrame[] {
  if (!pairingCode.test(code)) throw new RangeError('Invalid pairing code')
  const value = Number.parseInt(code, 16)
  const digits = (value * 2 ** 20 + check(value)).toString(3).padStart(DATA_SYMBOLS, '0')
  const frames: ColourFrame[] = []
  let last = 0
  function show(index: number, phase: ColourFrame['phase']) {
    last = index
    frames.push({ colour: PAIRING_PALETTE[index]!, durationMs: COLOUR_FRAME_MS, fadeMs: 72, phase })
  }
  for (const index of PREAMBLE) show(index, 'calibration')
  for (const digit of digits) show((last + Number(digit) + 1) % 4, 'data')
  for (const digit of END) show((last + digit + 1) % 4, 'end')
  return frames
}

export type DecodeProgress =
  | { phase: 'seeking' }
  | { phase: 'calibrated'; symbols: number }
  /** `colour`: the last one read, as its place in PAIRING_PALETTE, as far as can be told yet. For showing only. */
  | { phase: 'reading'; symbols: number; colour: number }
  | { phase: 'unreadable'; reason: 'timing' | 'colour' | 'end' | 'check' }
  | { phase: 'decoded'; code: string }

function chroma([r, g, b]: Rgb): Rgb | null {
  const sum = r + g + b
  if (!Number.isFinite(sum) || sum < 50 || Math.min(r, g, b) < 0 || Math.max(r, g, b) > 255) return null
  return [r * 300 / sum, g * 300 / sum, b * 300 / sum]
}

const difference = (a: Rgb, b: Rgb): Rgb => [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
const distance = (a: Rgb, b: Rgb) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2])

function average(points: ColourSample[], from: number, to: number): Rgb | undefined {
  let r = 0, g = 0, b = 0, n = 0
  for (const { at, rgb } of points) {
    if (at < from || at > to) continue
    r += rgb[0]; g += rgb[1]; b += rgb[2]; n++
  }
  if (n) return [r / n, g / n, b / n]
}

function references(points: ColourSample[]) {
  if (points.length !== PREAMBLE.length) return
  const palette = points.slice(0, 4).map(p => p.rgb)
  const [gold, blue, green, violet] = palette as [Rgb, Rgb, Rgb, Rgb]
  if (gold[2] >= blue[2] || green[0] >= gold[0] || green[1] <= violet[1] || blue[0] >= violet[0]) return
  if (distance(gold, points[4]!.rgb) > 90) return
  if (palette.some((a, i) => palette.slice(i + 1).some(b => distance(a, b) < 43))) return
  return palette
}

/** Detect the fast change across a fade, then measure on either side of it. */
export function createColourDecoder(): { sample(sample: ColourSample): DecodeProgress; reset(): void } {
  const window: ColourSample[] = []
  const history: ColourSample[] = []
  let progress: DecodeProgress
  let edge: number | undefined
  let palette: Rgb[] | undefined
  let count = 0
  let initialError = 0, peakError = 0
  let paths: { last: number; word: number; cost: number; end: boolean }[]

  function reset() {
    window.length = history.length = 0
    progress = { phase: 'seeking' }
    edge = palette = undefined
    count = 0
    initialError = peakError = 0
    paths = [{ last: 0, word: 0, cost: 0, end: true }]
  }
  reset()

  function read(at: number, before: Rgb, after: Rgb): DecodeProgress {
    const gap = at - (history.at(-1)?.at ?? -Infinity)
    if (gap > 590) {
      if (palette) return { phase: 'unreadable', reason: 'timing' }
      history.length = 0
    }
    // Round two may open on the same colour that ended round one.
    if (!history.length) history.push({ at: at - COLOUR_FRAME_MS, rgb: before })
    history.push({ at, rgb: after })
    if (history.length > PREAMBLE.length) history.shift()
    if (!palette) {
      palette = references(history)
      return palette ? { phase: 'calibrated', symbols: 0 } : progress
    }

    // The reference may be seconds old. White balance barely moves across a single fade.
    const delta = difference(after, before)
    const next: typeof paths = []
    let minError = Infinity
    for (const [i, ref] of palette.entries()) {
      const error = distance(after, ref)
      minError = Math.min(error, minError)
      const candidates: typeof paths = []
      for (const { last, word, cost, end } of paths) {
        if (i === last) continue
        const relative = distance(delta, difference(ref, palette[last]!))
        const score = cost + 0.45 * error ** 2 + relative ** 2
        const digit = (i - last + 3) % 4
        candidates.push({ last: i, cost: score, word: count < DATA_SYMBOLS ? word * 3 + digit : word,
          end: end && (count < DATA_SYMBOLS || digit === END[count - DATA_SYMBOLS]) })
      }
      next.push(...candidates.sort((a, b) => a.cost - b.cost).slice(0, 2))
    }
    if (count < 8) initialError += minError / 8
    else peakError = Math.max(peakError, minError)
    paths = next.sort((a, b) => a.cost - b.cost)
    count++
    if (count < DATA_SYMBOLS + END.length) return { phase: 'reading', symbols: Math.min(count, DATA_SYMBOLS), colour: paths[0]!.last }
    // A sudden change after very stable readings can indicate a hidden lens switch.
    if (initialError < 10 && peakError > 50) return { phase: 'unreadable', reason: 'colour' }
    const matches = paths.slice(0, 2).filter(({ word, cost, end }) => {
      const value = Math.floor(word / 2 ** 20)
      return cost - paths[0]!.cost < 12000 && end && value <= 0xffffff && check(value) === word % 2 ** 20
    })
    if (matches.length !== 1) return { phase: 'unreadable', reason: paths[0]!.end ? 'check' : 'end' }
    const value = Math.floor(matches[0]!.word / 2 ** 20)
    return { phase: 'decoded', code: value.toString(16).padStart(6, '0') }
  }

  function sample({ at, rgb }: ColourSample): DecodeProgress {
    if (progress.phase === 'decoded' || progress.phase === 'unreadable') return progress
    if (!Number.isFinite(at) || at <= (window.at(-1)?.at ?? -Infinity)) return progress
    const colour = chroma(rgb)
    if (!colour) return progress
    while (window.length && at - window[0]!.at > 520) window.shift()
    window.push({ at, rgb: colour })
    if (edge === undefined) {
      if (at - (history.at(-1)?.at ?? -Infinity) < 250) return progress
      const previous = average(window, at - 198, at - 75)
      if (previous && distance(previous, colour) > 36) edge = at
    } else if (at - edge >= 128) {
      let centre = edge, largest = 0
      for (let i = 1; i < window.length; i++) {
        const a = window[i - 1]!, b = window[i]!
        if (b.at < edge - 90 || a.at > edge + 85) continue
        const change = distance(a.rgb, b.rgb)
        if (change > largest) { largest = change; centre = (a.at + b.at) / 2 }
      }
      const before = average(window, centre - 208, centre - 52)
      const after = average(window, centre + 52, centre + 230)
      if (before && after && distance(before, after) > 42) progress = read(centre, before, after)
      edge = undefined
    }
    return progress
  }

  return { sample, reset }
}

export function decodeColours(samples: readonly ColourSample[]): DecodeProgress {
  const decoder = createColourDecoder()
  let result: DecodeProgress = { phase: 'seeking' }
  for (const sample of samples) result = decoder.sample(sample)
  return result
}
