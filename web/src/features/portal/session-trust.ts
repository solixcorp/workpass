import { ApiError } from '@/lib/api'

/** The sign-in that was asked last, so that the next page of apps does not ask again. Only one is kept: a new sign-in replaces it. */
export const ASKED_KEY = 'workpass.session-trust-asked'

type Store = Pick<Storage, 'getItem' | 'setItem'>

function browserStore(): Store | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

export function askedAlready(sessionId: string, store: Store | null = browserStore()): boolean {
  try {
    return store?.getItem(ASKED_KEY) === sessionId
  } catch {
    return false
  }
}

export function markAsked(sessionId: string, store: Store | null = browserStore()): void {
  try {
    store?.setItem(ASKED_KEY, sessionId)
  } catch {
    // Without storage the page remembers it until it is reloaded.
  }
}

/** Two plain numbers: how long without use, and how long since the sign-in. */
export const trustRule = (idleDays: number, maxDays: number) => `${idleDays}일 동안 쓰지 않거나 로그인한 지 ${maxDays}일이 지나면 다시 로그인해야 해요.`

export const trustSaid = (idleDays: number, maxDays: number) => `이 기기를 신뢰해요. 쓰는 동안은 로그인이 이어지고, ${trustRule(idleDays, maxDays)}`

/** Why trusting did not work, and whether asking again could change that. */
export function trustProblem(cause: unknown): { text: string; final: boolean } {
  if (cause instanceof ApiError) {
    const code = (cause.body as { code?: unknown } | null)?.code
    if (cause.status === 409) return { text: '로그인한 지 시간이 지나서 지금은 신뢰할 수 없어요. 다시 로그인하면 물어볼게요.', final: true }
    if (cause.status === 403 && code === 'device_risk') return { text: 'VPN이나 프록시가 확인돼서 지금은 이 기기를 신뢰할 수 없어요.', final: true }
  }
  return { text: '신뢰하지 못했어요. 잠시 후 다시 시도해 주세요.', final: false }
}
