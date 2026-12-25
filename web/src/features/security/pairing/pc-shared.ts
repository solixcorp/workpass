import { ALIGNMENT_COLOUR, COLOUR_FRAME_MS, COLOUR_PLAYBACK_MS, type Rgb } from '@/lib/pairing/colours'
import type { PairingStatus } from '@/lib/pairing/api'
import type { Failure } from './messages'

export const TOTAL_FRAMES = Math.round(COLOUR_PLAYBACK_MS / COLOUR_FRAME_MS)
export const css = (rgb: Rgb) => `rgb(${rgb.map((value) => Math.round(value)).join(' ')})`
export const ALIGNMENT = css(ALIGNMENT_COLOUR)

export type Ended = 'complete' | 'cancelled' | 'failed' | 'expired'
export type Problem = { reason: Failure; live?: PairingStatus }
export type StagedStatus = PairingStatus & { phone: NonNullable<PairingStatus['phone']> }
