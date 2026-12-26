import type { FederationProvider } from '@/lib/federation'
import type { IdxState, IdxUi } from '@/lib/idx'
import type { EnrollmentView } from '@/lib/mfa'
import { ApiError, apiFetch } from '@/lib/api'
import type { OpaqueSignInResult, Send } from '@/lib/opaque'
import type { StepUpMethodUi, StepUpUi } from '@/lib/step-up'
import recorded from './screens.json'

/**
 * Answers the sign-in's requests in the server's place. The screens are the server's own, recorded in
 * screens.json (tests/web/sign-in-debug.test.ts writes them and fails when they are out of date).
 */

type Recorded = {
  messages: IdxUi['messages']
  screens: Record<ScreenKey, { name: string; ui: Omit<IdxUi, 'messages'> }>
  second: StepUpUi
  enrollment: EnrollmentView
}
export type ScreenKey = 'first' | 'location' | 'list' | 'password' | 'passwordOnly' | 'passkey' | 'sms' | 'smsCode' | 'email' | 'emailCode' | 'otp'
const { messages, screens, second, enrollment } = recorded as unknown as Recorded

/** What a request asks for. Several addresses can belong to one of them. */
export type Op =
  | 'start' | 'identify' | 'choose' | 'password' | 'otp' | 'send' | 'verify' | 'link' | 'passkey' | 'location' | 'federation'
  | 'second' | 'second-send' | 'second-passkey' | 'push'

/** What comes after a credential was right. */
export type After = 'done' | 'second' | 'enroll' | 'app-second' | 'forbidden' | 'again' | 'expired' | 'limit' | 'error' | 'offline'

/** How late every answer is. The page calls 2.5 s slow and offers a retry after 5.5 s. */
export const SPEEDS = { normal: 0, slow: 3500, late: 8000, never: Number.POSITIVE_INFINITY } as const
export type Speed = keyof typeof SPEEDS

export const PROVIDER: FederationProvider = { slug: 'debug', name: 'Microsoft', kind: 'oidc', loginUrl: '/auth/federation/debug/start' }
const TRACE = 'WP-7K3Q-9FXM-2BTR'
const WAIT = 20

/** Any point of the curve will do: the generator. */
const LOCATION_KEY = 'BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU'

const LIST: ScreenKey[] = ['password', 'passkey', 'sms', 'email']
const OP_OF: Record<string, Op> = {
  '/idp/idx/introspect': 'start',
  '/idp/idx/identify': 'identify',
  '/idp/idx/challenge': 'choose',
  '/idp/idx/code/send': 'send',
  '/idp/idx/code/verify': 'verify',
  '/idp/idx/request-link': 'link',
  '/api/auth/passkey/generate-authenticate-options': 'passkey',
  '/api/auth/passkey/verify-authentication': 'passkey',
  '/api/location/challenge': 'location',
  '/api/location/proof': 'location',
  '/api/auth/two-factor/send-otp': 'second-send',
  '/api/auth/two-factor/verify-totp': 'second',
  '/api/auth/two-factor/verify-otp': 'second',
  '/api/auth/two-factor/verify-backup-code': 'second',
  '/api/mfa/hotp/verify': 'second',
  '/api/mfa/otp/confirm': 'second',
  '/api/mfa/duo/verify': 'push',
  '/api/security/step-up/passkey/options': 'second-passkey',
  '/api/security/step-up/passkey/verify': 'second-passkey',
}
/** Only the panel's own hook asks this one: the password never becomes a request here. */
export const PASSWORD_PATH = '/__debug/password'

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
const says = (errorSummary: string, status: number, code?: string) => json({ errorSummary, ...(code ? { code } : {}) }, status, { 'X-Trace-Id': TRACE })

/** The step the page would have built from the server's answer. */
export function screen(key: ScreenKey, identifier: string | null): IdxState {
  const { name, ui } = screens[key]
  return { stateHandle: `debug:${key}`, step: name, ui: { ...ui, messages }, appLabel: 'WorkPass', identifier: key === 'first' || key === 'location' ? null : identifier }
}

/** The second-factor step with these methods only, or with all of them. */
export const secondFactor = (...keys: StepUpMethodUi['key'][]): StepUpUi =>
  keys.length > 0 ? { ...second, methods: second.methods.filter((method) => keys.includes(method.key)) } : second

export class DebugServer {
  /** Every request is answered here, none reaches the real server. On once a step came from here. */
  simulated = false
  speed: Speed = 'normal'
  after: After = 'done'
  /** The answer to the next request of one kind, once. */
  armed: { op: Op; outcome: string } | null = null
  /** Where the browser would have gone. */
  left: string | null = null
  private account = ''
  private enrolled = false
  /** The enrolment was opened by hand, whatever is chosen for after a sign-in. */
  private owes = false
  private afterDone = false
  private readonly changed: () => void
  private readonly signedQuery: () => string

  constructor(changed: () => void = () => undefined, signedQuery: () => string = () => '') {
    this.changed = changed
    this.signedQuery = signedQuery
  }

  set(next: Partial<Pick<DebugServer, 'speed' | 'after' | 'armed' | 'left'>>): void {
    Object.assign(this, next)
    this.changed()
  }

  /** A step is opened by hand: from here on nothing is real, and nothing of the last run counts. */
  begin(account: string, owes = false): void {
    this.simulated = true
    this.account = account
    this.owes = owes
    this.enrolled = false
    this.afterDone = false
    this.set({ armed: null, left: null })
  }

  /** The page wants to leave for `address`. A sign-in that never happened stays where it is. */
  holds(address: string): boolean {
    if (!this.simulated) return false
    this.set({ left: address })
    return true
  }

  /** Whether a request, or a browser dialog, of this kind is answered here. */
  answers(op: Op | undefined): boolean {
    return this.simulated || (op !== undefined && this.armed?.op === op)
  }

  opOf(path: string): Op | undefined {
    return OP_OF[path] ?? (path.startsWith('/auth/federation/') ? 'federation' : undefined)
  }

  /** The chosen outcome, used up; `ok` when nothing was chosen. */
  take(op: Op): string {
    if (this.armed?.op !== op) return 'ok'
    const { outcome } = this.armed
    this.set({ armed: null })
    return outcome
  }

  /** The outcome of a browser dialog, when it is not the one in front of the person. Used up only if it ends there. */
  dialog(op: Op, ends: string[]): string | null {
    if (!this.answers(op)) return null
    const outcome = this.armed?.op === op ? this.armed.outcome : 'ok'
    return ends.includes(outcome) ? this.take(op) : 'ok'
  }

  /** Null: not a request of the sign-in, or not one to answer here. Throws when there is no connection. */
  answer(path: string, body: Record<string, unknown>): Response | null {
    if (path === PASSWORD_PATH) return this.password(body.otp === true ? 'otp' : 'password')
    const op = this.opOf(path)
    if (op) {
      if (!this.answers(op)) return null
      return this.one(op, path, body)
    }
    if (!this.simulated) return null
    switch (path) {
      case '/api/auth/oauth2/continue': return this.finish()
      case '/api/auth/sign-out': return json({ success: true })
      case '/api/auth/get-session': return json(null)
      // Asked before a retry whether the first try had counted.
      case '/api/security/step-up/challenge': return says('No session', 401)
      case '/api/federation/lookup':
      case '/api/federation/saml/lookup': return json({ provider: null })
      case '/api/mfa/push/devices': return json({ devices: [] })
      case '/api/mfa/enrollment': return json({ ...enrollment, mustEnroll: (this.owes || this.after === 'enroll') && !this.enrolled })
      case '/api/auth/two-factor/enable':
        return json({ method: 'totp', totpURI: `otpauth://totp/WorkPass:${encodeURIComponent(this.account)}?secret=JBSWY3DPEHPK3PXP&issuer=WorkPass`, backupCodes: ['debug-00001', 'debug-00002', 'debug-00003', 'debug-00004'] })
      case '/api/mfa/hotp/enroll': return json({ secretBase32: 'JBSWY3DPEHPK3PXP', tokenId: 'debug' })
      default: return path.startsWith('/api/mfa/') || path.startsWith('/idp/idx/') ? json({ ok: true }) : null
    }
  }

  /** The answers every request can get. */
  private common(outcome: string): Response | null {
    if (outcome === 'offline') throw new TypeError('Failed to fetch')
    if (outcome === 'error') return says('Service unavailable', 503)
    if (outcome === 'limit') return json({ errorSummary: messages.rate_limited, reason: 'rate_limited' }, 429, { 'Retry-After': String(WAIT) })
    if (outcome === 'misses') return says('세 번 틀려서 로그인을 처음부터 다시 시작해요.', 401, 'too_many_misses')
    if (outcome === 'expired') return says('세션이 만료되었습니다. 처음부터 다시 시도하세요.', 401)
    return null
  }

  private step(key: ScreenKey): Response {
    this.simulated = true
    const { stateHandle, step, ui, appLabel, identifier } = screen(key, this.account)
    return json({ stateHandle, remediation: { value: [{ name: step, ui }] }, app: { value: { label: appLabel } }, ...(identifier ? { user: { value: { identifier } } } : {}) })
  }

  /** A credential was right. */
  private proven(): { stepUpChallenge?: unknown; user: { email: string } } {
    this.simulated = true
    this.enrolled = this.owes = false
    this.afterDone = false
    const user = { email: this.account }
    return this.after === 'second' ? { user, stepUpChallenge: { required: true, methods: [], expiresAt: null, trustable: false, ui: second } } : { user }
  }

  private one(op: Op, path: string, body: Record<string, unknown>): Response {
    // The first of two requests: what was chosen happens later, in the browser's dialog or at the second one.
    const early = path.endsWith('options') && ['ok', 'cancel', 'refused', 'location'].includes(this.armed?.op === op ? this.armed.outcome : 'ok')
    // The position is encrypted for real; nobody opens it. A failure happens here already, an answer at the second request.
    if (path === '/api/location/challenge' && !['limit', 'error', 'offline'].includes(this.armed?.op === op ? this.armed.outcome : 'ok')) {
      return json({ challengeId: 'ZGVidWctbG9jYXRpb24tMQ', publicKey: LOCATION_KEY, expiresAt: new Date(Date.now() + 60_000).toISOString() })
    }
    if (early) return json({ challenge: 'ZGVidWc', rpId: 'localhost', allowCredentials: [], userVerification: 'preferred', timeout: 60_000 })
    if (op === 'identify' && typeof body.identifier === 'string') this.account = body.identifier
    const outcome = this.take(op)
    const common = this.common(outcome)
    if (common) return common
    switch (op) {
      case 'start': return this.step(outcome === 'location' ? 'location' : 'first')
      case 'identify': return this.step(outcome === 'password' ? 'passwordOnly' : 'list')
      case 'choose': {
        const chosen = (body.authenticator as { id?: string } | undefined)?.id
        const at = screens.list.ui.options.findIndex((option) => option.id === chosen)
        return this.step(chosen === undefined ? 'list' : at < 0 ? 'otp' : LIST[at]!)
      }
      case 'send': {
        const sms = body.channel === undefined ? String(body.stateHandle).includes('sms') : body.channel === 'sms'
        if (outcome === 'mismatch') return says('번호가 맞지 않아요. 2번 더 틀리면 처음으로 돌아가요.', 400, 'last4_mismatch')
        return this.step(sms ? 'smsCode' : 'emailCode')
      }
      case 'verify':
        if (outcome === 'wrong') return says(messages.code_invalid, 400, 'code_invalid')
        if (outcome === 'denied') return says(messages.denied, 403, 'denied')
        if (outcome === 'location') return says(messages.location_denied, 403, 'location_denied')
        return json(this.proven())
      case 'passkey':
        if (outcome === 'location') return says('location', 403, 'location_denied')
        return outcome === 'refused' ? says('Refused', 401) : json(this.proven())
      case 'location':
        if (outcome === 'outside') return json({ ok: false, reason: 'not_verified' }, 403)
        if (outcome === 'unavailable') return json({ ok: false }, 400)
        this.simulated = true
        return json({ ok: true })
      case 'federation': {
        if (outcome === 'gone') return says('Not found', 404)
        if (outcome === 'down') return says('Bad gateway', 502)
        this.simulated = true
        // What the browser gives a script for a redirect it was told not to follow. It cannot be made directly.
        return Object.defineProperty(json(null), 'type', { value: 'opaqueredirect' })
      }
      case 'second':
        if (outcome === 'wrong') return says(second.messages.invalid_code, 400)
        this.simulated = this.enrolled = true
        return json({ ok: true })
      case 'second-send':
        if (outcome === 'mismatch') return says(String(body.confirm).includes('@') ? '이메일이 맞지 않아요. 2번 더 틀리면 처음으로 돌아가요.' : '번호가 맞지 않아요. 2번 더 틀리면 처음으로 돌아가요.', 400, 'destination_mismatch')
        if (outcome === 'undeliverable') return says('지금은 코드를 보낼 수 없어요. 다른 방법으로 확인해 주세요.', 409, 'delivery_unavailable')
        this.simulated = true
        return json({ ok: true })
      case 'push':
        if (outcome === 'ok') this.simulated = true
        return json({ result: outcome === 'ok' ? 'allow' : 'deny' })
      case 'second-passkey':
        if (outcome === 'refused') return says('Refused', 403)
        this.simulated = true
        return json({ ok: true })
      default: return json({ ok: true })
    }
  }

  /** In place of opaqueSignIn: the exchange itself cannot be answered by anyone without the account. */
  async signIn(send: Send, otp: boolean): Promise<OpaqueSignInResult> {
    try {
      return await send((signal) => apiFetch<OpaqueSignInResult>(PASSWORD_PATH, { method: 'POST', body: JSON.stringify({ otp }), signal }))
    } catch (error) {
      if (error instanceof ApiError && error.status === 429) return { status: 'rate_limited', retryAfter: error.retryAfter }
      throw error
    }
  }

  /** What opaqueSignIn would have returned, as an answer. */
  private password(op: 'password' | 'otp'): Response | null {
    if (!this.answers(op)) return null
    const outcome = this.take(op)
    const common = this.common(outcome)
    if (common) return common
    switch (outcome) {
      case 'wrong': return json({ status: 'invalid_credentials' })
      case 'otp': return this.otp(false)
      case 'otp-device': return this.otp(true)
      case 'denied': return json({ status: 'denied', trace: TRACE })
      case 'location': return json({ status: 'location_denied', trace: TRACE })
      case 'unavailable': return json({ status: 'unavailable' })
      default: return json({ status: 'ok', stepUp: this.proven().stepUpChallenge ?? null })
    }
  }

  private otp(passwordHeld: boolean): Response {
    // The step that follows is asked for next, and has to come from here as well.
    this.simulated = true
    return json({ status: 'authenticator_required', passwordHeld })
  }

  /** The end of the sign-in: once whatever was chosen for it, then the application. */
  private finish(): Response {
    const outcome = this.afterDone ? 'done' : this.after
    this.afterDone = true
    const common = this.common(outcome)
    if (common) return common
    if (outcome === 'app-second') return json({ error: 'mfa_required', ui: second }, 403)
    if (outcome === 'forbidden') return says('access_denied', 403)
    return json({ url: outcome === 'again' ? `/sign-in?${this.signedQuery()}` : '/' })
  }
}
