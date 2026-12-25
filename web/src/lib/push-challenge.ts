import { ApiError, apiFetch } from '@/lib/api'
import type { Delivery } from '@/lib/deliveries'
import type { StepUpMethodUi, StepUpUi } from '@/lib/step-up'

/**
 * Approval on another device, from the side that asks for it: a number is shown here and pressed there
 * (features/security/push-devices-section.tsx). Free of React so the polling can be tested on its own.
 */

/** The server keeps a request open this long. */
export const PUSH_LIFETIME = 180_000
/** Milliseconds between one answer and the next question. */
export const POLL_EVERY = 2_000
/** The same while the tab is hidden; it asks at once when it is shown again. */
export const POLL_HIDDEN = 10_000
/** A question without an answer is given up after this, and asked again. */
export const POLL_LIMIT = 10_000
const POLL_SLOWEST = 8_000
/** After its time is over, how long the server may take to say so before we say it ourselves. */
export const EXPIRY_GRACE = 10_000

export type PushStatus = 'pending' | 'approved' | 'denied' | 'expired'
/** `deliveries`: the devices told of it and how, labels only. Missing from an older server. */
export type PushChallenge = { challengeId: string; number: number; expiresAt: string; deliveries?: Delivery[] }

/** The default method for sign-in screens that discover approval devices separately. */
export const PUSH_METHOD: StepUpMethodUi = {
  key: 'workpass_push',
  label: '휴대폰이나 태블릿에서 숫자 누르기',
  description: '승인 기기로 등록한 휴대폰이나 태블릿에서 숫자를 눌러 확인해요.',
  fieldLabel: '',
  input: 'number',
  send: { label: '승인 요청 보내기', hint: '이 화면에 나오는 숫자를 휴대폰이나 태블릿에서 누르세요.' },
}

/**
 * Whether the person has a phone or tablet to approve on (POST /api/mfa/push/offer): `line` says where the request
 * goes ("내 휴대폰으로 문자를 보내요"), `unavailable` why it cannot be used now (this very phone, or too many
 * requests). Null: none is registered, so there is no such method.
 */
export type PushOffer = { line: string; unavailable?: string } | null

/**
 * Add delivery details to the app's method or add the method to a sign-in screen that allows it.
 */
export function withPush(ui: StepUpUi, offer: PushOffer): StepUpUi {
  if (!offer || ui.push === false) return ui
  const existing = ui.methods.find((method) => method.key === PUSH_METHOD.key)
  const base = existing ?? PUSH_METHOD
  const method: StepUpMethodUi = {
    ...base,
    // The row reads the same wherever the method comes from (an owner's wording).
    label: PUSH_METHOD.label,
    ...(offer.line ? { description: offer.line, send: { label: base.send?.label ?? '승인 요청 보내기', hint: `${offer.line}. 이 화면에 나오는 숫자를 그 기기에서 누르세요.` } } : {}),
    ...(offer.unavailable ? { unavailable: offer.unavailable } : {}),
  }
  return { ...ui, methods: existing ? ui.methods.map((entry) => entry === existing ? method : entry) : [...ui.methods, method] }
}

/** Asks where a request from this sign-in would go. `here`: the device ids this browser holds keys for. */
export async function requestOffer(here: readonly string[], signal?: AbortSignal): Promise<PushOffer> {
  return (await apiFetch<{ offer: PushOffer }>('/api/mfa/push/offer', { method: 'POST', body: JSON.stringify({ here }), signal })).offer
}

/** This browser in two words, the way the server names the signed-in devices ("Windows Chrome"). */
export function browserLabel(userAgent: string): string {
  const os = /Windows/i.test(userAgent) ? 'Windows'
    : /iPhone|iPad|iPod/i.test(userAgent) ? 'iOS'
      : /Android/i.test(userAgent) ? 'Android'
        : /Mac OS X|Macintosh/i.test(userAgent) ? 'Mac'
          : /Linux|X11/i.test(userAgent) ? 'Linux'
            : ''
  const browser = /Edg\//.test(userAgent) ? 'Edge'
    : /OPR\/|Opera/.test(userAgent) ? 'Opera'
      : /Firefox\/|FxiOS\//.test(userAgent) ? 'Firefox'
        : /Chrome\/|CriOS\//.test(userAgent) ? 'Chrome'
          : /Safari\//.test(userAgent) ? 'Safari'
            : ''
  return [os, browser].filter(Boolean).join(' ') || '알 수 없는 기기'
}

/**
 * How long the request is still open, by this device's clock. A clock that is wrong by minutes would call a
 * new request finished, so an impossible answer becomes the full time; the server decides in the end anyway.
 */
export function lifetimeOf(expiresAt: string, now: number): number {
  const left = Date.parse(expiresAt) - now
  return left > 0 && left <= PUSH_LIFETIME ? left : PUSH_LIFETIME
}

/** 161 → "2:41". */
export function clockText(seconds: number): string {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`
}

/** `here`: the approval devices this browser holds keys for. It cannot answer its own request, so they are not told. */
export function requestPush(contextLabel: string, signal: AbortSignal, appOpening?: string, here: readonly string[] = []): Promise<PushChallenge> {
  return apiFetch('/api/mfa/push/challenges', {
    method: 'POST', body: JSON.stringify({ contextLabel, ...(here.length ? { here } : {}) }), signal,
    headers: appOpening ? { 'X-WorkPass-App-Opening': appOpening } : undefined,
  })
}

/** The answer also says where the request went, once the providers have answered. */
export function pollPush(id: string, signal: AbortSignal): Promise<{ status: PushStatus; deliveries?: Delivery[] }> {
  return apiFetch(`/api/mfa/push/challenges/${encodeURIComponent(id)}/poll`, { method: 'POST', body: '{}', signal })
}

type Timer = { now(): number; set(run: () => void, ms: number): unknown; clear(timer: unknown): void }
type Page = { hidden(): boolean; onShown(run: () => void): () => void }

const browserTimer: Timer = {
  now: () => Date.now(),
  set: (run, ms) => setTimeout(run, ms),
  clear: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
}

const browserPage: Page = {
  hidden: () => document.visibilityState === 'hidden',
  onShown: (run) => {
    const changed = () => {
      if (document.visibilityState === 'visible') run()
    }
    document.addEventListener('visibilitychange', changed)
    return () => document.removeEventListener('visibilitychange', changed)
  },
}

/**
 * Asks until the request is decided, one question at a time. A failed question is only asked again, later each
 * time; `onTrouble` says when it has failed twice in a row and when it works again. Returns what stops it.
 */
export function watchPush({
  poll,
  lifetime,
  onEnd,
  onTrouble,
  timer = browserTimer,
  page = browserPage,
}: {
  poll: (signal: AbortSignal) => Promise<{ status: PushStatus }>
  /** Milliseconds the request is still open. */
  lifetime: number
  onEnd: (status: Exclude<PushStatus, 'pending'>) => void
  onTrouble?: (trouble: boolean) => void
  timer?: Timer
  page?: Page
}): () => void {
  const until = timer.now() + lifetime
  let stopped = false
  let next: unknown = null
  let asking: AbortController | null = null
  let failures = 0

  const stop = () => {
    if (stopped) return
    stopped = true
    timer.clear(next)
    asking?.abort()
    leave()
  }
  const end = (status: Exclude<PushStatus, 'pending'>) => {
    stop()
    onEnd(status)
  }
  const plan = (ms: number) => {
    // The end of its time is worth a question of its own, so that it shows at once.
    const left = until - timer.now()
    next = timer.set(ask, left > 0 ? Math.min(ms, left) : ms)
  }
  const ask = async () => {
    next = null
    const question = new AbortController()
    asking = question
    const limit = timer.set(() => question.abort(), POLL_LIMIT)
    let wait = page.hidden() ? POLL_HIDDEN : POLL_EVERY
    try {
      const { status } = await poll(question.signal)
      if (stopped) return
      if (failures > 1) onTrouble?.(false)
      failures = 0
      if (status !== 'pending') return end(status)
    } catch (error) {
      if (stopped) return
      const status = error instanceof ApiError ? error.status : 0
      // The session or the request is gone: nothing will be decided any more.
      if (status === 401 || status === 403 || status === 404) return end('expired')
      failures += 1
      if (failures === 2) onTrouble?.(true)
      const later = Math.min(POLL_EVERY * 2 ** (failures - 1), POLL_SLOWEST)
      wait = Math.max(wait, later, status === 429 && error instanceof ApiError ? (error.retryAfter ?? 0) * 1000 : 0)
    } finally {
      timer.clear(limit)
      asking = null
    }
    if (timer.now() >= until + EXPIRY_GRACE) return end('expired')
    plan(wait)
  }

  const leave = page.onShown(() => {
    if (stopped || asking) return
    timer.clear(next)
    void ask()
  })
  plan(POLL_EVERY)
  return stop
}
