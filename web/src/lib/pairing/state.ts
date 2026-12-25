import type { PairingClaim, PairingStart, PairingStatus, Round } from './api'
import type { CameraFailure } from './camera'
import type { DecodeProgress } from './colours'

export type PcPairing = { status: PairingStatus | null; key: string | null; playing: Round | null }
export type PcEvent =
  | { type: 'started'; value: PairingStart }
  | { type: 'status'; value: PairingStatus }
  | { type: 'playing'; round: Round }
  | { type: 'stopped'; round: Round }
  | { type: 'reset' }
export type PcPhase = 'idle' | 'scan_qr' | 'install_app' | 'position_phone' | 'start_round' | 'playing' | 'waiting_for_read'
  | 'finishing' | 'complete' | 'cancelled' | 'failed' | 'expired'

export const initialPcPairing: PcPairing = { status: null, key: null, playing: null }

const ORDER: Record<PairingStatus['state'], number> = {
  waiting_phone: 0, install: 1, position: 2, ready: 3, reading: 4, verified: 5,
  complete: 6, cancelled: 6, failed: 6, expired: 6,
}
export const isTerminal = (status: PairingStatus) => ORDER[status.state] === 6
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
    case 'started': return { status: event.value.status, key: event.value.key, playing: null }
    case 'playing': return state.status && !isTerminal(state.status) && isSameRound(state.status, event.round) ? { ...state, playing: event.round } : state
    case 'stopped': return state.playing && isSameRound(state.playing, event.round) ? { ...state, playing: null } : state
    case 'status': {
      if (!newer(state.status, event.value)) return state
      return { ...state, status: event.value, key: event.value.state === 'waiting_phone' ? state.key : null }
    }
  }
}

export function pcPhase({ status, playing }: PcPairing): PcPhase {
  if (!status) return 'idle'
  if (isTerminal(status)) return status.state as 'complete' | 'cancelled' | 'failed' | 'expired'
  if (playing) return 'playing'
  switch (status.state) {
    case 'waiting_phone': return 'scan_qr'
    case 'install': return 'install_app'
    case 'position': return 'position_phone'
    case 'ready': return 'start_round'
    case 'reading': return 'waiting_for_read'
    default: return 'finishing'
  }
}

export type PhonePairing = {
  status: PairingStatus | null; hasLink: boolean; installed: boolean; camera: 'off' | 'on' | CameraFailure
  decode: DecodeProgress; notifications: PairingClaim['notifications']; claiming: boolean
}
export type PhoneEvent =
  | { type: 'status'; value: PairingStatus }
  | { type: 'claiming' }
  | { type: 'claim_failed' }
  | { type: 'claimed'; value: PairingClaim }
  | { type: 'camera'; value: PhonePairing['camera'] }
  | { type: 'decode'; round: Round; value: DecodeProgress }

export type PhonePhase = 'idle' | 'join' | 'install_app' | 'open_or_claim' | 'enable_camera' | 'align' | 'await_colours'
  | 'calibrate' | 'read_colours' | 'finish' | 'complete' | 'cancelled' | 'failed' | 'expired'
const SEEKING: DecodeProgress = { phase: 'seeking' }

export function initialPhonePairing({ hasLink = false, installed = false } = {}): PhonePairing {
  return { status: null, hasLink, installed, camera: 'off', decode: SEEKING, claiming: false, notifications: null }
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
        ...state, status: next, hasLink: false, camera: running ? state.camera : 'off',
        decode: running && state.status && isSameRound(state.status, next) ? state.decode : SEEKING,
      }
    }
  }
}

export function phonePhase({ status, hasLink, installed, claiming, camera, decode }: PhonePairing): PhonePhase {
  if (!status) return hasLink ? 'join' : 'idle'
  if (isTerminal(status)) return status.state as 'complete' | 'cancelled' | 'failed' | 'expired'
  if (status.state === 'waiting_phone') return 'join'
  if (!installed) return 'install_app'
  if (status.state === 'install' || claiming) return 'open_or_claim'
  if (status.state === 'verified') return 'finish'
  if (camera !== 'on') return 'enable_camera'
  if (status.state === 'position') return 'align'
  if (status.state === 'ready') return 'await_colours'
  return decode.phase === 'seeking' ? 'calibrate' : 'read_colours'
}
