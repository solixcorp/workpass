import { ApiError, apiFetch, NetworkError } from '@/lib/api'
import { withParticle } from '@/features/notifications/notice'
import type { Delivery } from '@/lib/deliveries'
import { MissingKey, signWithDevice, type KeyStore } from '@/lib/push-device'

/**
 * An app's request to sign this person in, answered on `/ciba`: on an approval device by tapping the number the app
 * shows, of three; anywhere by turning it down. Free of React.
 */

export type CibaRequest = {
  id: string
  clientName: string
  scopes: string[]
  /** The app's own words: never to be mistaken for ours. */
  bindingMessage: string | null
  /** The three to choose from, in the order to show. None for a request that can only be turned down. */
  numbers: string[]
  createdAt: number
  expiresAt: number
  /** The phones and tablets it was sent to and how; missing while this session still owes its second factor. */
  deliveries?: Delivery[]
}

export type Decision = { decision: 'approve'; number: string; deviceId: string; signature: string } | { decision: 'deny' }
type Answer = { status: 'approved' | 'denied'; reason?: string }

/** How a request ended. `gone`: answered elsewhere, or its time was over. */
export type Ended = 'approved' | 'denied' | 'wrong_number' | 'gone'
/** Why an answer did not count. The request is still open. `device`: this browser cannot approve (any more). */
export type Trouble = 'number' | 'device' | 'mfa' | 'refused' | 'signed_out' | 'offline' | 'unavailable'

/** Seconds the server keeps a request open. */
const LIFETIME = 300

/** The request a notice leads to; anything that is not an id is dropped, which shows all of them. */
export function cibaSearch(search: Record<string, unknown>): { request?: string } {
  return typeof search.request === 'string' && /^[0-9a-f]{64}$/.test(search.request) ? { request: search.request } : {}
}

export const fetchPending = () => apiFetch<{ requests: CibaRequest[] }>('/api/ciba/pending')

export const sendDecision = (id: string, decision: Decision) =>
  apiFetch<Answer>('/api/ciba/decide', { method: 'POST', body: JSON.stringify({ request: id, ...decision }) })

/** Tells the phones and tablets again, under the same limits as the first time. */
export const resendCiba = (id: string) =>
  apiFetch<{ deliveries: Delivery[] }>(`/api/ciba/requests/${encodeURIComponent(id)}/resend`, { method: 'POST', body: '{}' })

/** What the approval device signs: the server checks exactly this text. Not the sign-in push answer's, so neither stands for the other. */
export const approvalText = (id: string, number: string): string => `workpass:ciba:v1:${id}:approve:${number}`

/** The approval, signed with this browser's key for `deviceId`. Throws `MissingKey` when this browser has none. */
export async function approval(id: string, number: string, deviceId: string, keys?: KeyStore): Promise<Decision> {
  return { decision: 'approve', number, deviceId, signature: await signWithDevice(deviceId, approvalText(id, number), keys) }
}

export function endedBy(answer: Answer): Ended {
  if (answer.status === 'approved') return 'approved'
  return answer.reason === 'wrong_number' ? 'wrong_number' : 'denied'
}

/** What a failed answer means: the request is over, or it is still open and this is in the way. */
export function failedBy(error: unknown): { ended: Ended } | { trouble: Trouble } {
  if (error instanceof NetworkError) return { trouble: 'offline' }
  // This browser's key is gone: it is no approval device any more.
  if (error instanceof MissingKey) return { trouble: 'device' }
  if (!(error instanceof ApiError)) return { trouble: 'unavailable' }
  if (error.status === 409) return { ended: 'gone' }
  if (error.status === 400) return { trouble: 'number' }
  if (error.status === 401) return { trouble: 'signed_out' }
  if (error.status === 403) {
    const reason = (error.body as { reason?: unknown } | null)?.reason
    if (reason === 'approval_device_required' || reason === 'invalid_device_signature' || reason === 'phone_only') return { trouble: 'device' }
    return { trouble: reason === 'mfa_required' || reason === 'step_up_required' ? 'mfa' : 'refused' }
  }
  return { trouble: 'unavailable' }
}

/**
 * Whole seconds still open, by this device's clock. Null when that clock must be wrong: the server had listed the
 * request at `since`, so it was open then. Only the server ends a request, never this number.
 */
export function secondsLeft({ expiresAt }: Pick<CibaRequest, 'expiresAt'>, since: number, now: number): number | null {
  const then = Math.ceil((expiresAt - since) / 1000)
  // A second or two of difference is no wrong clock.
  if (!(then > 0 && then <= LIFETIME + 5)) return null
  return Math.min(Math.max(0, Math.ceil((expiresAt - now) / 1000)), LIFETIME)
}

/** The time left for a screen reader, which hears it only when it gets there: "약 3분 남음". */
export const roughlyLeft = (seconds: number): string => (seconds >= 60 ? `약 ${Math.round(seconds / 60)}분 남음` : '1분 안에 끝나요')

export const askedBy = (app: string): string => `${withParticle(app, '이')} 로그인 승인을 요청했어요`

/** \u00a0 keeps two words that belong together on one line. */
export const ENDED: Record<Ended, { title: string; text: string }> = {
  approved: { title: '로그인을 승인했어요', text: '앱 화면으로 돌아가세요. 몇 초 안에 저절로 이어져요.' },
  denied: { title: '요청을 거절했어요', text: '앱에 로그인되지 않았어요. 내가 시작하지 않았다면 누군가 내 이메일 주소로 로그인하려고 한 거예요. 또\u00a0오면 다시 거절하세요.' },
  wrong_number: { title: '숫자가 달라서 요청이 끝났어요', text: '앱에 로그인되지 않았어요. 직접 로그인하던 중이라면 앱에서 다시 시작하세요.' },
  gone: { title: '이미 답했거나 시간이 지난 요청이에요', text: '아직 로그인하지 못했다면 앱에서 다시 시작하세요.' },
}

export const TROUBLE: Record<Trouble, { title: string; text: string }> = {
  number: { title: '숫자를 다시 골라 주세요', text: '보이는 세 숫자 가운데 하나만 고를 수 있어요. 요청은 아직 열려 있어요.' },
  device: { title: '이 기기로는 승인할 수 없어요', text: '승인 기기로 등록한 휴대폰이나 태블릿에서 다시 승인하세요. 거절은 여기서도 할 수 있어요.' },
  mfa: { title: '2차 인증을 먼저 해야 해요', text: '화면 위에 본인 확인 안내가 보이면 확인을 마치고 다시 승인하세요. 보이지 않으면 보안에서 2차 인증을 설정하세요.' },
  refused: { title: '지금은 승인할 수 없어요', text: '회사 정책이나 지금 있는 위치 때문에 막혔어요. 필요하면 관리자에게 문의하세요. 거절은 할 수 있어요.' },
  signed_out: { title: 'WorkPass 로그인이 끝났어요', text: '이 페이지를 새로고침해서 로그인한 뒤 다시 고르세요.' },
  // It may have arrived; the list then says so by itself.
  offline: { title: '서버에서 답을 받지 못했어요', text: '인터넷 연결을 확인하고 다시 시도하세요.' },
  unavailable: { title: '아직 처리하지 못했어요', text: '요청은 그대로 있어요. 잠시 뒤 다시 시도하세요.' },
}
