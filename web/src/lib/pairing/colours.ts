import { pairingCode } from '../../../../src/mfa/pairing-contract'

export type Rgb = readonly [red: number, green: number, blue: number]
export type ColourSample = { at: number; rgb: Rgb }
export type ColourFrame = { colour: Rgb; durationMs: number; fadeMs: number; phase: 'calibration' | 'data' | 'end' }

// A fixed, muted palette with similar luminance. The larger colour patch uses this entire palette as specified.
export const PAIRING_PALETTE: readonly Rgb[] = [[86, 137, 188], [72, 157, 150], [161, 114, 169], [160, 147, 79], [186, 111, 104]]
export const ALIGNMENT_COLOUR: Rgb = [91, 158, 83]
export const MIN_COLOUR_INTERVAL_MS = 400
export const COLOUR_FRAME_MS = 440
const FADE_MS = 72
const PREAMBLE = [0, 1, 2, 3, 4, 0, 2]
const END = [3, 2, 3]
const DATA_SYMBOLS = 20 // 24 code bits + CRC-16, two bits in every transition.
export const COLOUR_PLAYBACK_MS = COLOUR_FRAME_MS * (PREAMBLE.length + DATA_SYMBOLS + END.length)

function crc16(bytes: readonly number[]): number {
  let crc = 0xffff
  for (const byte of bytes) {
    crc ^= byte << 8
    for (let bit = 0; bit < 8; bit++) crc = ((crc << 1) ^ (crc & 0x8000 ? 0x1021 : 0)) & 0xffff
  }
  return crc
}

function frame(index: number, phase: ColourFrame['phase']): ColourFrame {
  return { colour: PAIRING_PALETTE[index]!, durationMs: Math.max(MIN_COLOUR_INTERVAL_MS, COLOUR_FRAME_MS), fadeMs: FADE_MS, phase }
}

/** Each symbol chooses one of the four colours other than the most recent one. */
export function encodeColours(code: string): ColourFrame[] {
  if (!pairingCode.test(code)) throw new RangeError('Invalid pairing code')
  const bytes = Array.from({ length: 3 }, (_, index) => Number.parseInt(code.slice(index * 2, index * 2 + 2), 16))
  const crc = crc16(bytes)
  const frames = PREAMBLE.map((index) => frame(index, 'calibration'))
  let last = PREAMBLE.at(-1)!
  function append(symbol: number, phase: 'data' | 'end') {
    last = (last + symbol + 1) % PAIRING_PALETTE.length
    frames.push(frame(last, phase))
  }
  for (const byte of [...bytes, crc >> 8, crc & 0xff]) {
    for (let shift = 6; shift >= 0; shift -= 2) append((byte >> shift) & 3, 'data')
  }
  for (const symbol of END) append(symbol, 'end')
  return frames
}

const mean = (colours: readonly Rgb[]): Rgb => [0, 1, 2].map((channel) =>
  colours.reduce((sum, colour) => sum + colour[channel]!, 0) / colours.length) as unknown as Rgb

/** Chroma in a fixed brightness range. This removes common exposure gain and preserves channel balance. */
function chroma(rgb: Rgb): Rgb | null {
  const sum = rgb[0] + rgb[1] + rgb[2]
  if (!Number.isFinite(sum) || sum < 50 || Math.min(...rgb) < 0 || Math.max(...rgb) > 255) return null
  return [rgb[0] * 300 / sum, rgb[1] * 300 / sum, rgb[2] * 300 / sum]
}

const distance = (a: Rgb, b: Rgb) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2])
const MIN_SEPARATION = 17
const SAME_PLATEAU = 12
type Plateau = { at: number; colour: Rgb }

/** Reports physical observations for the display. Only a result carrying `code` can be submitted. */
export type DecodeProgress =
  | { phase: 'seeking' }
  | { phase: 'calibrated' | 'reading'; symbols: number }
  | { phase: 'unreadable'; reason: 'timing' | 'colour' | 'end' | 'check' }
  | { phase: 'decoded'; code: string }

/** An incremental decoder with no dependencies on display time, the expected code, or the camera. */
export function createColourDecoder(): { sample(sample: ColourSample): DecodeProgress; reset(): void } {
  let lastAt = -Infinity
  let window: Plateau[] = []
  let history: Plateau[] = []
  let calibration: Rgb[] | null = null
  let lastIndex = 0
  let symbols: number[] = []
  let progress: DecodeProgress = { phase: 'seeking' }

  function reset() {
    lastAt = -Infinity
    window = []
    history = []
    calibration = null
    symbols = []
    progress = { phase: 'seeking' }
  }

  function lost(reason: Extract<DecodeProgress, { phase: 'unreadable' }>['reason']): DecodeProgress {
    calibration = null
    symbols = []
    return progress = { phase: 'unreadable', reason }
  }

  function sample({ at, rgb }: ColourSample): DecodeProgress {
    if (!Number.isFinite(at) || at <= lastAt || progress.phase === 'decoded') return progress
    lastAt = at
    const colour = chroma(rgb)
    if (!colour) return progress
    window = window.filter((point) => at - point.at <= 220)
    // Keep only a contiguous plateau, dropping the mixed frames seen during a cross-fade.
    if (window.some((point) => distance(point.colour, colour) > 10)) window = []
    window.push({ at, colour })
    if (window.length < 3 || at - window[0]!.at < 105) return progress
    const stable = mean(window.map((point) => point.colour))
    const previous = history.at(-1)
    if (previous && distance(previous.colour, stable) < SAME_PLATEAU) return progress
    const plateau = { at: window[0]!.at, colour: stable }
    const gap = previous ? plateau.at - previous.at : Infinity
    // A stable-looking refresh band can appear within a held colour. It is too early to be a new slot.
    if (gap < 225) return progress
    const onTime = gap <= 710
    history = onTime ? [...history.slice(1 - PREAMBLE.length), plateau] : [plateau]

    if (!calibration) {
      if (history.length === PREAMBLE.length) {
        const colours = history.map((point) => point.colour)
        const palette = colours.slice(0, PAIRING_PALETTE.length)
        const separated = palette.every((a, index) => palette.slice(index + 1).every((b) => distance(a, b) >= MIN_SEPARATION))
        if (separated && distance(colours[5]!, palette[0]!) < SAME_PLATEAU && distance(colours[6]!, palette[2]!) < SAME_PLATEAU) {
          calibration = palette
          lastIndex = PREAMBLE.at(-1)!
          return progress = { phase: 'calibrated', symbols: 0 }
        }
      }
      return progress
    }

    if (!onTime) return lost('timing')
    const [closest, next] = calibration.map((reference, index) => ({ index, distance: distance(reference, stable) }))
      .sort((a, b) => a.distance - b.distance)
    if (!closest || !next || closest.distance > 20 || next.distance - closest.distance < 6 || closest.index === lastIndex) return lost('colour')
    const symbol = (closest.index - lastIndex + PAIRING_PALETTE.length - 1) % PAIRING_PALETTE.length
    lastIndex = closest.index
    const reference = calibration[lastIndex]!
    // Nudge each reference as white balance shifts, only after a confident decision.
    calibration[lastIndex] = mean([reference, reference, reference, reference, stable])
    if (symbols.length >= DATA_SYMBOLS && symbol !== END[symbols.length - DATA_SYMBOLS]) return lost('end')
    symbols.push(symbol)
    if (symbols.length < DATA_SYMBOLS + END.length) return progress = { phase: 'reading', symbols: Math.min(symbols.length, DATA_SYMBOLS) }

    const bytes = Array.from({ length: DATA_SYMBOLS / 4 }, (_, index) =>
      symbols.slice(index * 4, index * 4 + 4).reduce((byte, part) => (byte << 2) | part, 0))
    if (crc16(bytes.slice(0, 3)) !== (bytes[3]! << 8 | bytes[4]!)) return lost('check')
    return progress = { phase: 'decoded', code: bytes.slice(0, 3).map((byte) => byte.toString(16).padStart(2, '0')).join('') }
  }

  return { sample, reset }
}

export function decodeColours(samples: readonly ColourSample[]): DecodeProgress {
  const decoder = createColourDecoder()
  let result: DecodeProgress = { phase: 'seeking' }
  for (const sample of samples) result = decoder.sample(sample)
  return result
}
