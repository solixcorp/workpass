import { ApiError, NetworkError } from './api'
import type { StepUpUi } from './step-up'

/**
 * One opening of an app: the server holds the app's own request, this browser is checked, and the request goes on
 * (docs/api/backend-api-v1.md, "Browser application openings"). Free of React, so the walk can be tested on its own.
 */

const openingPage = /^\/verify-device\?opening=[0-9a-f-]{36}$/

export function appOpeningPage(value: unknown): string | null {
  return typeof value === 'string' && openingPage.test(value) ? value : null
}

export function appOpeningFrom(error: unknown): string | null {
  if (!(error instanceof ApiError) || error.status !== 428) return null
  const body = error.body as { error?: unknown; verificationUrl?: unknown } | null
  return body?.error === 'device_verification_required' ? appOpeningPage(body.verificationUrl) : null
}

/**
 * A request that may have to pass the device check first. Then the browser goes there, the check's page sends the
 * request itself, and this never settles: the pressed button stays busy, so nothing is sent twice on the way out.
 */
export async function throughCheck<T>(request: Promise<T>, go: (address: string) => void = (address) => window.location.replace(address)): Promise<T> {
  try {
    return await request
  } catch (error) {
    const page = appOpeningFrom(error)
    if (!page) throw error
    go(page)
    return new Promise<T>(() => undefined)
  }
}

/** The app being opened, when it is a registered one. */
type Named = { app?: { name: string; icon: string | null } | null }

type Stage = Named &
  (
    /** `fingerprint`: send a new event; `openSource`: send the open-source id (the server's fallback); neither: nothing. */
    | { state: 'device_required'; fingerprint: boolean; openSource?: boolean }
    | { state: 'checking' }
    | { state: 'location_required'; verificationUrl: string }
    | { state: 'mfa_required'; ui: StepUpUi; bindFactor: boolean; reasons?: string[]; expiresAt: string }
    | { state: 'ready'; resumeUrl: string; delivery: 'navigate' | 'json' }
  )

export type FactorStage = Extract<Stage, { state: 'mfa_required' }>

/** Where the walk ends: the browser is on its way, a factor is asked for, or what was held has been answered here. */
export type Stop = { at: 'leaving' } | { at: 'factor'; stage: FactorStage } | { at: 'answered'; answer: unknown }

/** The app's own request was sent and did not go through. It is sent once, so there is nothing to try again. */
export class AnswerFailed extends Error {
  constructor(cause: unknown) {
    super('The held request failed', { cause })
    this.name = 'AnswerFailed'
  }
}

/** The check is still going on after this long: whoever started it is gone. */
export const CHECK_LIMIT = 20_000
export const ASK_AGAIN = 500

/** The account's device lookups are used up for the moment: the opening stays as it was, so it is tried again. */
export const WAIT_LIMIT = 60_000
export const WAIT_TRIES = 3

export class CheckStuck extends Error {
  constructor() {
    super('The device check did not finish')
    this.name = 'CheckStuck'
  }
}

export type Steps = {
  call: <T>(path: string, init?: RequestInit) => Promise<T>
  /** The device's event id, single use. Only asked for when the server wants one. */
  event: () => Promise<string | null>
  /** The open-source id, while the server's fallback is on. */
  openId?: () => Promise<string | null>
  /** Sends the browser on, without leaving this page in its history. */
  go: (address: string) => void
  wait: (ms: number) => Promise<void>
  now: () => number
  onApp?: (app: NonNullable<Named['app']>) => void
  /** Seconds the screen waits before it checks again; 0 once it goes on. */
  onWait?: (seconds: number) => void
}

type Busy = { state: 'rate_limited'; error: ApiError; app?: undefined }

function rateLimited(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 429 && (error.body as { error?: unknown } | null)?.error === 'lookup_rate_limited'
}

/** Only an address of this site; the server never sends another. */
function here(address: string): string {
  if (!/^\/(?![/\\])/.test(address)) throw new Error('Unexpected address')
  return address
}

/**
 * From wherever the opening stands to the next thing a person has to do, or out of the page. Every step is taken at
 * most once: the check is submitted once, and asking again after it can only end in an answer.
 */
export async function passOpening(id: string, signal: AbortSignal, { call, event, openId, go, wait, now, onApp, onWait }: Steps): Promise<Stop> {
  const path = `/api/security/app-openings/${id}`
  let started = now()
  let submitted = false
  let waited = 0
  const ask = (init: RequestInit = {}) =>
    call<Stage>(path, { ...init, signal }).catch((error: unknown): Stage | Busy => {
      if (error instanceof ApiError && error.status === 409 && (error.body as { state?: unknown } | null)?.state === 'checking') return { state: 'checking' }
      if (rateLimited(error)) return { state: 'rate_limited', error }
      throw error
    })

  let stage = await ask()
  for (;;) {
    signal.throwIfAborted()
    if (stage.app) onApp?.(stage.app)
    switch (stage.state) {
      case 'device_required': {
        if (submitted) throw new CheckStuck()
        const fingerprintEventId = stage.fingerprint ? await event() : null
        const browserId = stage.openSource && openId ? await openId() : null
        signal.throwIfAborted()
        submitted = true
        stage = await ask({ method: 'POST', body: JSON.stringify({ fingerprintEventId, ...(browserId ? { browserId } : {}) }) })
        break
      }
      case 'rate_limited': {
        // Nothing was checked, so the check is sent again, with a new event, once the server's wait is over.
        const seconds = stage.error.retryAfter ?? 5
        if (++waited > WAIT_TRIES || seconds * 1000 > WAIT_LIMIT) throw stage.error
        onWait?.(seconds)
        await wait(seconds * 1000)
        signal.throwIfAborted()
        onWait?.(0)
        submitted = false
        started = now()
        stage = await ask()
        break
      }
      case 'checking':
        if (now() - started > CHECK_LIMIT) throw new CheckStuck()
        await wait(ASK_AGAIN)
        signal.throwIfAborted()
        stage = await ask()
        break
      case 'location_required':
        go(here(stage.verificationUrl))
        return { at: 'leaving' }
      case 'mfa_required':
        return { at: 'factor', stage }
      case 'ready':
        if (stage.delivery === 'navigate') {
          go(here(stage.resumeUrl))
          return { at: 'leaving' }
        }
        // Without the signal: once it is sent it counts, whether or not this page is still there.
        try {
          return { at: 'answered', answer: await call(here(stage.resumeUrl), { method: 'POST', body: '{}' }) }
        } catch (error) {
          const next = error instanceof ApiError && error.status === 428 ? error.body as Partial<Stage> | null : null
          if (next?.state !== 'location_required' || typeof next.verificationUrl !== 'string') throw new AnswerFailed(error)
          go(here(next.verificationUrl))
          return { at: 'leaving' }
        }
      default:
        throw new Error('Unknown stage')
    }
  }
}

/** The same question again after a factor was confirmed: what was confirmed did not count. */
export const sameFactor = (before: FactorStage, after: FactorStage): boolean =>
  before.bindFactor === after.bindFactor && String(before.reasons ?? '') === String(after.reasons ?? '')

/** Milliseconds this opening still has. A clock that is wrong by minutes gives the full time; the server ends it anyway. */
export function openingLeft(expiresAt: string, now: number): number {
  const full = 5 * 60_000
  const left = Date.parse(expiresAt) - now
  return left > 0 && left <= full ? left : full
}

// ── What a refusal says ────────────────────────────────────────────────────────────────────────────

export type OpeningRefusal = {
  title: string
  text: string
  /** `retry`: the same opening can go on. The others start again: at the person's apps, at the sign-in, or by adding a factor. */
  way: 'retry' | 'apps' | 'sign-in' | 'security'
  /** What the administrator can look it up with; the code is only copied along, never shown. */
  code: string
  trace: string | null
  /** Seconds the server asked to wait before the retry, when it said so. */
  wait?: number | null
}

type Words = Omit<OpeningRefusal, 'code' | 'trace' | 'wait'>

const again = '내 앱에서 다시 여세요.'
const ask = '계속되면 관리자에게 문의하세요.'

/** Each refusal code of the contract, when nothing more is known about it. */
const REFUSED: Record<string, Words> = {
  location_denied: { title: '여기에서는 열 수 없어요', text: `이 앱은 정해진 장소나 네트워크에서만 열 수 있어요. 회사 네트워크에 연결한 뒤 ${again}`, way: 'apps' },
  device_posture_denied: { title: '이 기기로는 열 수 없어요', text: '기기가 회사 보안 기준에 맞지 않아요. 관리자에게 문의하세요.', way: 'apps' },
  device_risk_denied: { title: '이 기기로는 열 수 없어요', text: '평소와 다른 접속으로 보여서 막았어요. 늘 쓰던 기기로 열거나 관리자에게 문의하세요.', way: 'apps' },
  mfa_unavailable: { title: '2차 인증을 할 수 없어요', text: `인증할 시간이 지났거나 지금 쓸 수 있는 인증 방법이 없어요. ${again} ${ask}`, way: 'apps' },
  approval_device_required: { title: '승인 기기를 등록하세요', text: '이 앱은 휴대폰 승인이 필요해요. 휴대폰에서 WorkPass를 열고 보안에서 승인 기기로 등록하세요.', way: 'security' },
  session_required: { title: '다시 로그인해 주세요', text: '로그인이 끝났어요. 로그인한 뒤 앱을 다시 여세요.', way: 'sign-in' },
  session_network_changed: { title: '다시 로그인해 주세요', text: '접속한 네트워크나 위치가 바뀌어서 로그아웃했어요. 로그인한 뒤 앱을 다시 여세요.', way: 'sign-in' },
  opening_expired: { title: '이미 끝난 요청이에요', text: `앱을 벌써 열었거나, 확인할 시간이 지났거나, 그사이 다른 앱을 많이 열었어요. ${again}`, way: 'apps' },
  lookup_rate_limited: { title: '잠시 뒤에 다시 시도하세요', text: '짧은 사이에 기기 확인을 여러 번 해서 잠깐 쉬고 있어요. 조금 기다린 뒤 다시 시도하세요.', way: 'retry' },
  verification_unavailable: { title: '기기를 확인하지 못했어요', text: `지금은 확인을 마칠 수 없어요. 잠시 뒤 다시 시도하세요. ${ask}`, way: 'retry' },
  opening_policy_changed: { title: '앱을 다시 열어 주세요', text: `그사이 앱의 인증 방식이 바뀌었어요. ${again}`, way: 'apps' },
  opening_mismatch: { title: '앱을 다시 열어 주세요', text: `요청한 앱과 열려는 앱이 달라서 멈췄어요. ${again}`, way: 'apps' },
  too_many_openings: { title: '열고 있는 앱이 너무 많아요', text: `열다 만 앱이 많아서 잠시 멈췄어요. 5분쯤 뒤에 ${again}`, way: 'apps' },
  invalid_request: { title: '앱을 다시 열어 주세요', text: `앱이 보낸 요청을 읽지 못했어요. ${again}`, way: 'apps' },
}

const at = (code: string, text: string): Words => ({ ...REFUSED[code]!, text })

/** What the check found, for as far as the person can do something about it. The first known one is said. */
const FOUND: Array<[code: string, signals: string[], words: Words]> = [
  ['location_denied', ['no_signal'], at('location_denied', `지금 있는 곳을 확인하지 못했어요. 위치 서비스를 켜거나 회사 네트워크에 연결한 뒤 ${again}`)],
  ['location_denied', ['needs_browser'], at('location_denied', '허용된 장소인지 확인하지 못했어요. 지정된 장소에서 브라우저의 위치 권한을 허용한 뒤 다시 열어 주세요.')],
  ['location_denied', ['no_places'], at('location_denied', '이 앱을 열 수 있는 장소가 아직 정해지지 않았어요. 관리자에게 문의하세요.')],
  ['device_posture_denied', ['device_not_managed'], at('device_posture_denied', `회사에 등록된 기기가 아니에요. 회사 기기로 ${again}`)],
  ['device_posture_denied', ['disk_not_encrypted'], at('device_posture_denied', `디스크 암호화가 꺼져 있어요. FileVault나 BitLocker를 켜고 잠시 뒤 ${again}`)],
  ['device_posture_denied', ['edr_unhealthy'], at('device_posture_denied', `회사 보안 프로그램이 제대로 돌고 있지 않아요. 켜져 있는지 확인하고 잠시 뒤 ${again}`)],
  ['device_posture_denied', ['os_family_not_allowed'], at('device_posture_denied', `이 앱은 지금 쓰는 운영체제에서 열 수 없어요. 다른 기기로 ${again}`)],
  ['device_posture_denied', ['missing_or_expired_report'], at('device_posture_denied', `기기의 보안 상태가 아직 도착하지 않았어요. 회사 보안 프로그램을 켜고 잠시 뒤 ${again}`)],
  ['device_risk_denied', ['tor_network_detected', 'vpn_detected', 'proxy_detected', 'datacenter_ip_detected'], at('device_risk_denied', `VPN이나 프록시를 거친 접속은 막혀 있어요. 끄고 나서 ${again}`)],
  ['device_risk_denied', ['developer_tools_detected'], at('device_risk_denied', `브라우저의 개발자 도구가 열려 있어요. 닫고 나서 ${again}`)],
  ['device_risk_denied', ['incognito_detected', 'privacy_settings_detected'], at('device_risk_denied', `시크릿 창이나 추적을 막는 설정에서는 기기를 확인할 수 없어요. 일반 창에서 ${again}`)],
  ['device_risk_denied', ['virtual_machine_detected', 'simulator_detected'], at('device_risk_denied', `가상 기기에서는 열 수 없어요. 실제 기기로 ${again}`)],
  ['device_risk_denied', ['impossible_travel', 'history_distance_exceeded', 'rapid_device_and_country_change', 'rapid_network_change', 'rapid_device_change'], at('device_risk_denied', `짧은 사이에 접속한 곳이나 기기가 크게 바뀌었어요. 잠시 뒤 늘 쓰던 기기로 ${again} ${ask}`)],
  ['device_risk_denied', ['missing_event', 'invalid_event', 'replayed_event', 'open_id_missing', 'open_id_invalid', 'geo_position_unavailable', 'low_identification_confidence'], { title: '기기를 확인하지 못했어요', text: `브라우저가 기기 확인을 막았을 수 있어요. 광고 차단 프로그램을 끄고 ${again} ${ask}`, way: 'apps' }],
  ['device_risk_denied', ['provider_unavailable', 'lookup_rate_limited'], { title: '기기를 확인하지 못했어요', text: `지금은 기기 확인을 할 수 없어요. 잠시 뒤 ${again} ${ask}`, way: 'apps' }],
]

const FAILED: Words = { title: '기기를 확인하지 못했어요', text: `잠시 뒤 다시 시도하세요. ${ask}`, way: 'retry' }

/** What to tell the person about an opening that cannot go on. Never a code: one we do not know reads as a failure. */
export function openingRefusal(error: unknown): OpeningRefusal {
  if (error instanceof AnswerFailed) return answerRefusal(error.cause)
  if (error instanceof NetworkError) return { title: '인터넷에 연결할 수 없어요', text: '연결을 확인한 뒤 다시 시도하세요.', way: 'retry', code: 'offline', trace: null }
  if (error instanceof CheckStuck) return { ...FAILED, text: `확인이 끝나지 않고 있어요. 다시 시도해도 그대로면 ${again}`, code: 'check_stuck', trace: null }
  if (!(error instanceof ApiError)) return { ...FAILED, code: 'unknown', trace: null }
  const body = error.body as { error?: unknown; reasons?: unknown; message?: unknown } | null
  const code = typeof body?.error === 'string' ? body.error : ''
  const reasons = Array.isArray(body?.reasons) ? body.reasons : []
  // The server gives a sentence only when the account lacks the factor this app wants.
  if (code === 'mfa_unavailable' && body?.message) {
    return { title: '2차 인증을 먼저 등록하세요', text: '이 앱이 요구하는 인증 방법이 계정에 없어요. 새 탭에서 등록을 마치고 돌아와 계속하세요. 등록한 뒤에도 이 앱을 위해 한 번 더 확인해요.', way: 'security', code, trace: error.trace }
  }
  const found = FOUND.find(([about, signals]) => about === code && signals.some((signal) => reasons.includes(signal)))
  const words = found?.[2] ?? (Object.hasOwn(REFUSED, code) ? REFUSED[code]! : FAILED)
  return { ...words, code: code || 'unknown', trace: error.trace, wait: words.way === 'retry' ? error.retryAfter : null }
}

/** An approval that was held while the device was checked. It was sent once, so the way on is always a new request. */
function answerRefusal(cause: unknown): OpeningRefusal {
  const sent = { way: 'apps' as const, code: 'held_request_failed', trace: cause instanceof ApiError ? cause.trace : null }
  if (cause instanceof ApiError && cause.status === 403) {
    return { title: '지금은 승인할 수 없어요', text: '회사 정책 때문에 막혔어요. 필요하면 관리자에게 문의하세요.', ...sent }
  }
  if (cause instanceof ApiError && cause.status < 500) {
    return { title: '이미 답했거나 시간이 지난 요청이에요', text: '아직 로그인하지 못했다면 앱이나 기기에서 다시 시작하세요.', ...sent }
  }
  return { title: '승인됐는지 확인하지 못했어요', text: '앱이나 기기 화면을 확인하고, 로그인되지 않았다면 거기서 다시 시작하세요.', ...sent }
}
