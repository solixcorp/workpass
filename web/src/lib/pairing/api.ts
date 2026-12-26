import { ApiError, NetworkError, apiFetch } from '@/lib/api'
import { isStandalone } from '@/lib/approval-place'
import { readDevice } from '@/lib/device-hint'
import { preparePairingKey, signPairingRead } from '@/lib/push-device'
import type { PairingClaim, PairingFailure, PairingPlayback, PairingRetry, PairingStart, PairingStatus, Round } from '../../../../src/mfa/pairing-contract'
import { screenSize } from './outline'

export { PAIRING_ATTEMPTS, pairingQrUrl, readPairingQr } from '../../../../src/mfa/pairing-contract'

export type { PairingClaim, PairingFailure, PairingMode, PairingPhone, PairingPlayback, PairingStart, PairingStatus, Round } from '../../../../src/mfa/pairing-contract'

export const PAIRING_POLL_MS = 1_250
const PATH = '/api/mfa/push/pairings'
const idPath = (id: string) => `${PATH}/${encodeURIComponent(id)}`
const device = () => ({ touchPoints: navigator.maxTouchPoints ?? 0, standalone: isStandalone() })

function post<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  return apiFetch(path, { method: 'POST', body: JSON.stringify(body), signal, cache: 'no-store' })
}

export const pairingApi = {
  /** Also finds the one this browser started before. */
  start: (signal?: AbortSignal) => post<PairingStart>(PATH, device(), signal),
  status: (id: string, signal?: AbortSignal) => apiFetch<PairingStatus>(idPath(id), { signal, cache: 'no-store' }),
  current: (signal?: AbortSignal) => {
    const here = device()
    if (!here.standalone) return Promise.resolve(null)
    const query = new URLSearchParams({ standalone: '1', touchPoints: String(here.touchPoints) })
    return apiFetch<PairingStatus | null>(`${PATH}/current?${query}`, { signal, cache: 'no-store' })
  },
  /** `qr` is what the computer's QR code held, for a pairing in QR mode. */
  claim: async (id: string, signal?: AbortSignal, qr?: string) => {
    const [publicKeyJwk, hint] = await Promise.all([preparePairingKey(id), readDevice().catch(() => null)])
    return post<PairingClaim>(`${idPath(id)}/claim`, { ...device(), publicKeyJwk, screen: screenSize(), model: hint?.model, ...(qr ? { qr } : {}) }, signal)
  },
  ready: (id: string, round: Round, signal?: AbortSignal) => post<PairingStatus>(`${idPath(id)}/ready`, roundValues(round), signal),
  play: (id: string, round: Round, signal?: AbortSignal) => post<PairingPlayback>(`${idPath(id)}/play`, roundValues(round), signal),
  read: async (id: string, round: Round, code: string, signal?: AbortSignal) => {
    const signature = await signPairingRead(id, round, code)
    return post<PairingStatus>(`${idPath(id)}/read`, { ...roundValues(round), code, signature }, signal)
  },
  retry: (id: string, round: Round, reason?: PairingRetry['reason'], signal?: AbortSignal) =>
    post<PairingStatus>(`${idPath(id)}/retry`, { ...roundValues(round), reason }, signal),
  cancel: (id: string, signal?: AbortSignal) => post<PairingStatus>(`${idPath(id)}/cancel`, {}, signal),
}

const roundValues = ({ attempt, round }: Round) => ({ attempt, round })

export function pairingFailure(error: unknown): PairingFailure | 'offline' | 'interrupted' | 'unknown' {
  if (error instanceof NetworkError) return 'offline'
  if (error instanceof DOMException && error.name === 'AbortError') return 'interrupted'
  if (!(error instanceof ApiError)) return 'unknown'
  const reason = (error.body as { reason?: PairingFailure } | null)?.reason
  return reason ?? (error.status === 401 ? 'unauthorized' : 'unknown')
}
