import type { PairingClaim, PairingStart, PairingStatus, Round } from './api'
import type { CameraFailure } from './camera'
import type { DecodeProgress } from './colours'

export type PcPairing = { status: PairingStatus | null; playing: Round | null }
export type PcEvent =
  | { type: 'started'; value: PairingStart }
  | { type: 'status'; value: PairingStatus }
  | { type: 'playing'; round: Round }
  | { type: 'stopped'; round: Round }
  | { type: 'reset' }
export type PcPhase = 'idle' | 'open_app' | 'position_phone' | 'start_round' | 'playing' | 'waiting_for_read'
  | 'finishing' | 'complete' | 'cancelled' | 'failed' | 'expired'

export const initialPcPairing: PcPairing = { status: null, playing: null }

const ORDER: Record<PairingStatus['state'], number> = {
  waiting_phone: 0, position: 1, ready: 2, reading: 3, verified: 4,
  complete: 5, cancelled: 5, failed: 5, expired: 5,
}
export const isTerminal = (status: PairingStatus) => ORDER[status.state] === 5
const isSameRound = (a: Round, b: Round) => a.attempt === b.attempt && a.round === b.round

/** Polls and mutation responses may arrive in either order. */
function newer(current: PairingStatus | null, next: PairingStatus): boolean {
  if (!current) return true
  if (current.id !== next.id || isTerminal(current)) return false
  if (current.attempt !== next.attempt) return current.attempt < next.attempt
  if (isTerminal(next)) return true
  if (current.round !== next.round) return current.round < next.round
  return ORDER[next.state] > ORDER[current.state] || (next.state === current.state && next.now >= current.now)
}

export function reducePcPairing(state: PcPairing, event: PcEvent): PcPairing {
  switch (event.type) {
    case 'reset': return initialPcPairing
    case 'started': return { status: event.value.status, playing: null }
    case 'playing': return state.status && !isTerminal(state.status) && isSameRound(state.status, event.round) ? { ...state, playing: event.round } : state
    case 'stopped': return state.playing && isSameRound(state.playing, event.round) ? { ...state, playing: null } : state
    case 'status': return newer(state.status, event.value) ? { ...state, status: event.value } : state
  }
}

export function pcPhase({ status, playing }: PcPairing): PcPhase {
  if (!status) return 'idle'
  if (isTerminal(status)) return status.state as 'complete' | 'cancelled' | 'failed' | 'expired'
  if (playing) return 'playing'
  switch (status.state) {
    case 'waiting_phone': return 'open_app'
    case 'position': return 'position_phone'
    case 'ready': return 'start_round'
    case 'reading': return 'waiting_for_read'
    default: return 'finishing'
  }
}

export type PhonePairing = {
  status: PairingStatus | null; camera: 'off' | 'on' | CameraFailure
  decode: DecodeProgress; notifications: PairingClaim['notifications']; claiming: boolean
}
export type PhoneEvent =
  | { type: 'status'; value: PairingStatus }
  | { type: 'claiming' }
  | { type: 'claim_failed' }
  | { type: 'claimed'; value: PairingClaim }
  | { type: 'camera'; value: PhonePairing['camera'] }
  | { type: 'decode'; round: Round; value: DecodeProgress }

export type PhonePhase = 'idle' | 'scan_qr' | 'enable_camera' | 'align' | 'await_colours'
  | 'calibrate' | 'read_colours' | 'finish' | 'complete' | 'cancelled' | 'failed' | 'expired'
const SEEKING: DecodeProgress = { phase: 'seeking' }

export const initialPhonePairing: PhonePairing = {
  status: null, camera: 'off', decode: SEEKING, claiming: false, notifications: null,
}

export function reducePhonePairing(state: PhonePairing, event: PhoneEvent): PhonePairing {
  switch (event.type) {
    case 'claiming': return { ...state, claiming: true }
    case 'claim_failed': return { ...state, claiming: false }
    case 'claimed': return {
      ...reducePhonePairing(state, { type: 'status', value: event.value.status }),
      claiming: false, notifications: event.value.notifications,
    }
    case 'camera': return { ...state, camera: event.value, decode: SEEKING }
    case 'decode': return state.camera === 'on' && state.status && !isTerminal(state.status) && isSameRound(state.status, event.round)
      ? { ...state, decode: event.value } : state
    case 'status': {
      const next = event.value
      if (!newer(state.status, next)) return state
      const running = next.state === 'position' || next.state === 'ready' || next.state === 'reading'
      return {
        ...state, status: next, camera: running ? state.camera : 'off',
        decode: running && state.status && isSameRound(state.status, next) ? state.decode : SEEKING,
      }
    }
  }
}

export function phonePhase({ status, claiming, camera, decode }: PhonePairing): PhonePhase {
  if (!status) return 'idle'
  if (isTerminal(status)) return status.state as 'complete' | 'cancelled' | 'failed' | 'expired'
  if (status.state === 'verified') return 'finish'
  if (status.mode === 'qr' && status.state === 'waiting_phone') return 'scan_qr'
  if (status.state === 'waiting_phone' || claiming || camera !== 'on') return 'enable_camera'
  if (status.state === 'position') return 'align'
  if (status.state === 'ready') return 'await_colours'
  return decode.phase === 'seeking' ? 'calibrate' : 'read_colours'
}
