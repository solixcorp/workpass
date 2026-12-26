import { ALIGNMENT_COLOUR, encodeColours, type Rgb } from '@/lib/pairing/colours'
import type { PairingStatus } from '@/lib/pairing/api'
import type { Failure } from './messages'

/** Colours in one round, and of them the ones that carry the code, as the encoder makes them. */
const SAMPLE = encodeColours('000000')
export const TOTAL_FRAMES = SAMPLE.length
export const DATA_FRAMES = SAMPLE.filter((frame) => frame.phase === 'data').length
export const css = (rgb: Rgb) => `rgb(${rgb.map((value) => Math.round(value)).join(' ')})`
export const ALIGNMENT = css(ALIGNMENT_COLOUR)

export type Ended = 'complete' | 'cancelled' | 'failed' | 'expired'
export type Problem = { reason: Failure; live?: PairingStatus }
export type StagedStatus = PairingStatus & { phone: NonNullable<PairingStatus['phone']> }
