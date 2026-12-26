import { startAuthentication } from '@simplewebauthn/browser'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { Building2Icon, EyeIcon, EyeOffIcon, IdCardIcon, KeyRoundIcon, MailIcon, MessageSquareIcon, MicrochipIcon, RectangleEllipsisIcon, SmartphoneIcon } from 'lucide-react'
import { lazy, Suspense, useEffect, useRef, useState, type ComponentProps, type FormEvent, type ReactNode } from 'react'
import { BrandMark } from '@/components/brand-mark'
import { AuthWait, SignInShell, type AuthMotion } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldSeparator } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group'
import { EnrollmentDialogs } from '@/features/security/mfa-section'
import { canOpenAdminConsole } from '@/lib/admin-roles'
import { ApiError, apiFetch, clientUnidentified } from '@/lib/api'
import { appOpeningFrom } from '@/lib/app-opening'
import { appBrandQuery, type AppBrand } from '@/lib/app-brand'
import { Abandoned, isBusy, Refusal, type Attempt, type Outcome, type RefusalDetail, type Task } from '@/lib/attempt'
import type { AuthSession } from '@/lib/auth-client'
import { checkFederationStart, federationFor, federationProvidersQuery, federationStart, rememberReturn, shortName, signInExtrasQuery, smartCardStart, takeRefused, type FederationProvider, type SignInRefusal } from '@/lib/federation'
import { deviceProof, fingerprintEventId, loginConfigQuery, prepareDeviceCheck, type LoginConfig } from '@/lib/fingerprint'
import { authorizeAddress, freshSignedRequest, onceMore, signInAgain } from '@/lib/fresh-request'
import {
  idxChallenge,
  idxIdentify,
  idxIntrospect,
  idxRequestLink,
  idxSendCode,
  idxVerifyCode,
  AFTER_PASSWORD_STEP,
  PASSWORD_STEP,
  type IdxIcon,
  type IdxState,
  type IdxUiAlternative,
  type IdxUiField,
  type IdxUiMessages,
} from '@/lib/idx'
import { keepAccount, keptAccount } from '@/lib/kept-account'
import { CLOCK_WRONG, currentPosition, positionEventId, positionOutcome, sendPosition, type ShareOutcome } from '@/lib/location'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { normalizeIdentifier, opaqueSignIn, type OpaqueSignInResult, type StepUpRequirement } from '@/lib/opaque'
import { passkeyWorkedHere, recommendedMethod, rememberPasskeyWorked, type MethodKind } from '@/lib/recommend'
import type { StepUpUi } from '@/lib/step-up'
import { mayOfferTrust, trustThisBrowser } from '@/lib/trust-browser'
import { useAttempts } from '@/lib/use-attempts'
import { ActionButton, ALERT_ID, AttemptStatus, ENTERING, EnteringSpinner, MethodList, methodName } from './attempt-controls'
import { APP_METHOD, appPreviewOn } from './app-preview/app-method'
import { debugLink, debugOn, type DebugStep } from './debug/link'
import { TwoFactorForm } from './two-factor-form'

/** Screens for a WorkPass app that does not exist yet; never part of a production build (app-preview/app-method.ts). */
const appPreview = import.meta.env.DEV && appPreviewOn()
const AppPreview = import.meta.env.DEV ? lazy(() => import('./app-preview/app-preview')) : null

/** The panel that opens every step and gives every answer; never part of a production build (debug/link.ts). */
const debug = import.meta.env.DEV && debugOn() ? debugLink : null

/** On to another address. */
function go(address: string): void {
  if (import.meta.env.DEV && debug?.server?.holds(address)) return
  window.location.assign(address)
}

const ICONS: Record<IdxIcon, ReactNode> = {
  password: <RectangleEllipsisIcon />,
  passkey: <KeyRoundIcon />,
  sms: <MessageSquareIcon />,
  email: <MailIcon />,
}

/** The methods that can be set up during a sign-in. */
const SETUP_ICONS: Record<NonNullable<EnrollmentView['methods'][number]['signIn']>['icon'], ReactNode> = {
  totp: <SmartphoneIcon />,
  sms: <MessageSquareIcon />,
  email: <MailIcon />,
  hotp: <MicrochipIcon />,
}

/** The second-factor screen an app's access policy asks for, when the server sent one. */
function appChallenge(body: unknown): StepUpUi | null {
  const { ui, requiredMethods } = (body ?? {}) as { ui?: StepUpUi; requiredMethods?: string[] }
  if (!ui || !Array.isArray(ui.methods) || ui.methods.length === 0) return null
  return { ...ui, push: ui.push ?? (!requiredMethods?.length || requiredMethods.includes('push')) }
}

const PROCEED: Record<IdxIcon, string> = { password: '비밀번호로 계속', passkey: '패스키로 계속', sms: '휴대폰으로 계속', email: '이메일로 계속' }

const CHECKING_DEVICE = '기기를 확인하는 중이에요…'
const TRUSTING = '이 브라우저를 등록하는 중이에요…'
const STARTED_OVER = '시간이 지나 처음부터 다시 시작했어요.'
const TYPE_AGAIN = '안전을 위해 비밀번호를 지웠어요. 다시 입력해 주세요.'

/** How long a typed password is kept for its retry. After that the person types it again. */
const SECRET_KEPT_MS = 60_000
/** And while the one-time code after it is being typed, or a second factor after which this browser can be trusted. */
const SECRET_KEPT_FOR_CODE_MS = 3 * 60_000
/** The first page load shows its card only when it takes longer than this. */
const QUIET_MS = 400
/** Whether to offer trust waits this long at most for the account's role. */
const ROLE_LIMIT_MS = 1500
/** The first step waits this long at most for the outside services; later they still appear, on their own. */
const PROVIDERS_MS = 1500

const FEDERATION_DENIED = '이 외부 계정으로는 로그인할 수 없어요. 비밀번호나 패스키로 로그인하거나 관리자에게 문의하세요.'
const SESSION_MOVED = '접속 네트워크 또는 위치가 변경되어 보안을 위해 세션이 종료되었어요. 다시 로그인해 주세요.'
const REQUEST_LOST = '로그인 요청을 확인하지 못했어요. 다시 로그인해 주세요.'
/** Why the sign-in before this one ended. */
const REFUSED: Record<SignInRefusal, string> = {
  denied: FEDERATION_DENIED, oauth: REQUEST_LOST, moved: SESSION_MOVED,
  challenge_terminated: '인증 코드를 5번 잘못 입력해 로그인이 종료됐어요. 15분 뒤 다시 로그인하세요.',
  too_many_misses: '번호나 이메일을 세 번 틀려서 처음으로 돌아왔어요. 다시 로그인해 주세요.',
}
const SMART_CARD_REFUSED = '스마트카드로 로그인할 수 없어요. 카드가 꽂혀 있는지 확인하거나 다른 방법으로 로그인하세요.'
const FEDERATION_DOWN = '외부 로그인에 연결할 수 없어요. 잠시 후 다시 시도하거나 다른 방법으로 로그인하세요.'
const FEDERATION_GONE = '지금은 쓸 수 없는 외부 로그인이에요. 다른 방법으로 로그인하세요.'

/** Requests that change nothing on the server, so a slow one may be sent a second time by itself. */
const REPEAT = { repeat: true }

type Direction = Exclude<AuthMotion, 'enter'>

/**
 * The sign-in. The whole screen is `idx.ui`, defined by the server; this page runs what each control
 * does. Every operation is a task on one clock (lib/attempt.ts), so its slowness, its retry and its
 * failure look the same everywhere, and nothing here may depend on whether the address has an account.
 */
export function LoginPage() {
  const queryClient = useQueryClient()
  const { oq: routeRequest } = useSearch({ from: '/login' })
  // Replaced in place when it expires while the page is open.
  const [oq, setOq] = useState(routeRequest)
  const [state, attempts] = useAttempts()
  // Both are read by the first load, on its clock.
  const { data: loginConfig } = useQuery({ ...loginConfigQuery, enabled: false })
  const { data: app } = useQuery({ ...appBrandQuery(routeRequest ?? ''), enabled: false })
  const { data: providers = [] } = useQuery({ ...federationProvidersQuery, enabled: false })
  const { data: extras } = useQuery({ ...signInExtrasQuery, enabled: false })
  /** The outside service the typed address's domain belongs to. */
  const [match, setMatch] = useState<FederationProvider | null>(null)
  const fingerprintConfig = loginConfig?.fingerprint ?? null

  const [idx, setIdx] = useState<IdxState | null>(null)
  const [stepUp, setStepUp] = useState<StepUpUi | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const [enrollKind, setEnrollKind] = useState<'totp' | 'otp' | 'hotp' | null>(null)
  const enrollment = useQuery({ ...enrollmentQuery, enabled: enrolling })
  const [values, setValues] = useState<Record<string, string>>({})
  const [identifier, setIdentifier] = useState('')
  // Asked on the first step, sent with the proof. Off, unless this browser kept the choice and the email with it.
  const [keepSignedIn, setKeepSignedIn] = useState(() => keptAccount() !== null)
  const rememberMe = loginConfig?.login.keepSignedIn === true ? keepSignedIn : undefined

  // Each step shown gets a new number, so the shell can bring it in from the side the person is heading.
  const [screen, setScreen] = useState<{ step: number; direction: Direction }>({ step: 0, direction: 'forward' })
  const messages = useRef<IdxUiMessages | null>(null)
  // What was tried or left in this sign-in, for the list.
  const [passedOver, setPassedOver] = useState<ReadonlySet<MethodKind>>(new Set())
  const [passkeyWorked, setPasskeyWorked] = useState(passkeyWorkedHere)
  /** Set once the server has confirmed the whole sign-in: the address it answered with. */
  const [destination, setDestination] = useState<string | null>(null)
  const [appOpen, setAppOpen] = useState(false)
  /** This browser holds a session (it came with one, or signed in here), so starting over must end it. */
  const signedIn = useRef(false)
  /** The person proved who they are on this page, so a request for yet another sign-in is the end of it. */
  const proven = useRef(false)
  /** This browser sent the kept email by itself: the choice it stands for stays in sight on the steps that follow. */
  const [kept, setKept] = useState(false)
  /** Whose email this browser keeps once the sign-in is through. */
  const provenAs = useRef<string | null>(null)

  const [late, setLate] = useState(false)
  useEffect(() => {
    const timer = setTimeout(() => setLate(true), QUIET_MS)
    return () => clearTimeout(timer)
  }, [])

  /**
   * The password while the step after it is open; never in the page itself. `right`: the server accepted it already.
   * `trust`: this browser is to be trusted once the second factor is through, which takes the password again.
   * `names`: what adds the records of the account's other sign-in names once that factor is through.
   */
  const held = useRef<{
    password: string; right: boolean; trust: boolean; names?: (password: string) => Promise<void>; timer: ReturnType<typeof setTimeout>
  } | null>(null)
  /** The choice as the step shows it; null when it is not offered. */
  const [trust, setTrust] = useState<boolean | null>(null)
  function drop() {
    clearTimeout(held.current?.timer)
    held.current = null
  }
  function hold(password: string, right: boolean) {
    held.current = { password, right, trust: false, timer: setTimeout(drop, SECRET_KEPT_FOR_CODE_MS) }
  }
  useEffect(() => {
    // The browser may keep a page it leaves, with everything in it.
    window.addEventListener('pagehide', drop)
    return () => {
      window.removeEventListener('pagehide', drop)
      drop()
    }
  }, [])

  /** Show another step. Nothing typed in the last one carries over. */
  function show(update: () => void, direction: Direction = 'forward') {
    drop()
    setValues({})
    setStepUp(null)
    setTrust(null)
    setEnrolling(false)
    setAppOpen(false)
    update()
    setScreen((current) => ({ step: current.step + 1, direction }))
  }

  const passOver = (method: MethodKind) => setPassedOver((current) => new Set(current).add(method))

  /** Another person, or the same one from the beginning. */
  function forget() {
    proven.current = false
    provenAs.current = null
    setKept(false)
    setIdentifier('')
    setMatch(null)
    setPassedOver(new Set())
  }

  function showIdx(next: IdxState, direction?: Direction) {
    messages.current = next.ui.messages
    show(() => setIdx(next), direction)
  }

  // ── What an answer that says no means ────────────────────────────────────────────────────────────

  /** Turns an answer below 500 into what the person reads; a failed request goes on to the clock. */
  function refuse(cause: unknown, fallback: string | undefined): never {
    if (!(cause instanceof ApiError) || cause.status >= 500) throw cause
    // Whichever way in was tried, the answer is about this browser: say so, with the code to report.
    if (clientUnidentified(cause)) throw new Refusal({ text: cause.message, place: 'box', code: 'client_unidentified', trace: cause.trace })
    const own = /[가-힣]/.test(cause.message) ? cause.message : null
    if (cause.status === 429) throw new Refusal({ text: cause.codeLocked ? cause.message : messages.current?.rate_limited ?? own ?? '', place: 'box', wait: cause.retryAfter })
    throw new Refusal({ text: own ?? fallback ?? '지금은 로그인할 수 없어요. 잠시 후 다시 시도하세요.', place: 'box' })
  }

  /** An idx answer. A 401 means the transaction is over (they last ten minutes): begin a new one. */
  async function idxStep(attempt: Attempt, send: (signal: AbortSignal) => Promise<IdxState>, email = identifier, shown?: () => void): Promise<Outcome> {
    let next: IdxState
    try {
      next = await attempt.request(send, REPEAT)
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) return startOver(attempt, email)
      return refuse(cause, messages.current?.unavailable)
    }
    await attempt.answered()
    showIdx(next)
    shown?.()
  }

  /** The email goes to the server: the screen after it, and the outside service its domain belongs to. */
  async function identified(stateHandle: string, email: string, signal: AbortSignal): Promise<IdxState> {
    // Read here and not from the render: the first load has only just fetched them.
    const known = queryClient.getQueryData<FederationProvider[]>(federationProvidersQuery.queryKey) ?? []
    const [next, found] = await Promise.all([idxIdentify(stateHandle, email, signal), known.length > 0 ? federationFor(email) : null])
    setMatch(found)
    // With one method the server skips the list, where the service (and the preview) has its row.
    const listed = found || (import.meta.env.DEV && appPreview)
    return listed && next.ui.options.length === 0 ? idxChallenge(next.stateHandle, undefined, signal) : next
  }

  // ── Starting ─────────────────────────────────────────────────────────────────────────────────────

  /** The first step, or the one after it when this browser keeps the email of whoever chose to stay signed in. */
  async function begin(attempt: Attempt, start: IdxState, direction?: Direction): Promise<void> {
    const email = start.ui.action === 'identify' ? keptAccount() : null
    if (!email) return showIdx(start, direction)
    if (queryClient.getQueryData<LoginConfig>(loginConfigQuery.queryKey)?.login.keepSignedIn !== true) {
      // The organization no longer lets anyone stay signed in.
      keepAccount(null)
      return showIdx(start, direction)
    }
    let next: IdxState
    try {
      next = await attempt.request((signal) => identified(start.stateHandle, email, signal), REPEAT)
    } catch (cause) {
      if (cause instanceof Abandoned) throw cause
      // The first step, with its other ways in; the email is there to be sent, or changed, by hand.
      showIdx(start, direction)
      setValues({ identifier: email })
      if (cause instanceof ApiError && cause.status < 500) return refuse(cause, start.ui.messages.unavailable)
      throw new Refusal({ text: start.ui.messages.unavailable, place: 'box' })
    }
    setIdentifier(email)
    setKept(true)
    showIdx(next, direction)
  }

  /** First load: who is asked to sign in, to what, and whether this browser already is. */
  const load: Task = async (attempt) => {
    const began = Date.now()
    const read = async <T,>(send: (signal: AbortSignal) => Promise<T>): Promise<T> => attempt.request(send, REPEAT)
    const [, , first, session] = await Promise.all([
      read((signal) => apiFetch<LoginConfig>('/api/config/login', { signal })).then((config) => {
        if (!config?.organization) throw new Error('The server sent no configuration')
        queryClient.setQueryData(loginConfigQuery.queryKey, config)
      }),
      read((signal) => apiFetch<{ app: AppBrand | null }>('/api/config/login/app', { method: 'POST', body: JSON.stringify({ oq }), signal })).then((body) => {
        queryClient.setQueryData(appBrandQuery(routeRequest ?? '').queryKey, body?.app ?? null)
      }),
      read((signal) => idxIntrospect(oq, { signal })),
      read((signal) => apiFetch<AuthSession | null>('/api/auth/get-session', { signal })).catch((cause: unknown) => {
        // Not being able to tell is not a reason to keep anyone from signing in.
        if (cause instanceof ApiError) return null
        throw cause
      }),
      // Off the clock: an extra way in must not hold up the others, nor fail them.
      Promise.race([
        Promise.all([queryClient.fetchQuery(federationProvidersQuery), queryClient.fetchQuery(signInExtrasQuery)]).catch(() => undefined),
        new Promise((resolve) => setTimeout(resolve, PROVIDERS_MS)),
      ]),
    ]).catch((cause: unknown) => refuse(cause, undefined))
    messages.current = first.ui.messages
    // Taken also when nothing is shown: with a session it is about an earlier sign-in.
    const refused = takeRefused()
    if (session) {
      // A browser that already holds a session only needs to resume the request.
      signedIn.current = true
      return attempt.next(finish)
    }
    if (Date.now() - began >= QUIET_MS) await attempt.answered()
    await begin(attempt, first)
    if (refused === 'denied') passOver('federation')
    if (refused) throw new Refusal({ text: REFUSED[refused], place: 'box' })
  }

  useEffect(() => {
    attempts.start('load', load)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeRequest])

  // A page brought back from the browser's memory holds a request that is already used: read it again.
  useEffect(() => {
    const back = (event: PageTransitionEvent) => {
      if (event.persisted) window.location.reload()
    }
    window.addEventListener('pageshow', back)
    return () => window.removeEventListener('pageshow', back)
  }, [])

  /** Back to the first step after a cancel, or on from the shared location. */
  async function first(attempt: Attempt, direction: Direction = 'back', skipLocation = false): Promise<void> {
    const next = await attempt
      .request((signal) => idxIntrospect(oq, { skipLocation, signal }), REPEAT)
      .catch((cause: unknown) => refuse(cause, messages.current?.unavailable))
    await attempt.answered()
    if (direction === 'forward') return begin(attempt, next, direction)
    showIdx(next, direction)
  }

  async function signOut(attempt: Attempt): Promise<void> {
    if (!signedIn.current) return
    await attempt
      .request((signal) => apiFetch('/api/auth/sign-out', { method: 'POST', body: '{}', signal }))
      .catch((cause: unknown) => {
        // Refused because there is no session any more: that is what was asked for.
        if (!(cause instanceof ApiError) || cause.status >= 500) throw cause
      })
    signedIn.current = false
  }

  /**
   * The request this page was opened with has expired, so nothing can be finished with it. Take a new
   * one and go back to a clean first step, keeping the email and the choice to stay signed in. A session
   * is ended first: with one, the new request would leave for the app or an error page instead.
   */
  async function startOver(attempt: Attempt, email: string): Promise<{ note: string }> {
    // Opened by somebody who was already signed in: an old tab or a link from anywhere. That must not end
    // their session; the application is simply asked for from the beginning, once.
    if (signedIn.current && !proven.current) {
      go(onceMore() ? authorizeAddress(oq ?? '') : '/error?code=request_expired')
      return attempt.hold()
    }
    await signOut(attempt)
    const request = await attempt.request((signal) => freshSignedRequest(oq ?? '', signal))
    if (!request) {
      go(authorizeAddress(oq ?? ''))
      return attempt.hold()
    }
    const next = await attempt
      .request((signal) => idxIntrospect(request, { signal }))
      .catch((cause: unknown) => refuse(cause, messages.current?.unavailable))
    await attempt.answered()
    setOq(request)
    showIdx(next, 'back')
    forget()
    setValues({ identifier: email })
    const reason = takeRefused()
    if (reason) throw new Refusal({ text: REFUSED[reason], place: 'box' })
    return { note: STARTED_OVER }
  }

  // ── Finishing ────────────────────────────────────────────────────────────────────────────────────

  /**
   * The credential is proven: resume the signed authorization request (WorkPass code flow). It can be
   * sent again as often as needed: the server only checks its signature and its ten minutes, and gives
   * out a new code each time. When those are over, `startOver` ends in a clean first step.
   */
  const finish: Task = async (attempt) => {
    let url: string | undefined
    try {
      const result = await attempt.request((signal) =>
        apiFetch<{ url?: string } | null>('/api/auth/oauth2/continue', {
          method: 'POST',
          body: JSON.stringify({ postLogin: true, oauth_query: oq }),
          signal,
        }),
      )
      url = result?.url
    } catch (cause) {
      const opening = appOpeningFrom(cause)
      if (opening) {
        if (proven.current) keepAccount(rememberMe ? provenAs.current : null)
        window.location.replace(opening)
        return
      }
      if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429) return refuse(cause, undefined)
      if (cause.status !== 403) return startOver(attempt, identifier)
      // The app asks for a second factor this session has not shown yet: offer exactly those.
      const challenge = appChallenge(cause.body)
      if (challenge) {
        await attempt.answered()
        show(() => setStepUp(challenge))
        return
      }
      // This session still owes the second factor its sign-in asked for (a page opened again, or back from
      // another provider): ask for it rather than calling the application closed.
      const reason = (cause.body as { reason?: string } | null)?.reason
      if (reason === 'step_up_required' || reason === 'mfa_required') {
        const open = await attempt
          .request((signal) => apiFetch<{ required: boolean; ui?: StepUpUi }>('/api/security/step-up/challenge', { signal }))
          .catch((failure: unknown) => refuse(failure, messages.current?.unavailable))
        const owed = open.required ? open.ui : undefined
        if (owed?.methods.length) {
          await attempt.answered()
          show(() => setStepUp(owed))
          return
        }
      }
      // Not allowed: say so on the first step, where another account can be used.
      const next = await attempt
        .request((signal) => idxIntrospect(oq, { signal }), REPEAT)
        .catch((failure: unknown) => refuse(failure, messages.current?.unavailable))
      showIdx(next, 'back')
      forget()
      const approvalRequired = (cause.body as { reason?: string } | null)?.reason === 'approval_device_required'
      throw new Refusal({
        text: approvalRequired ? cause.message : next.ui.messages.forbidden_app,
        place: 'box', code: approvalRequired ? 'approval_device_required' : 'access_denied', trace: cause.trace,
      })
    }
    if (!url) throw new Error('The server sent no address to go on to')
    // The application wants a new sign-in, so this one does not count. Following the address would come
    // back here, find the same session and go round without end: show the first step instead.
    const again = signInAgain(url)
    if (again) {
      const next = await attempt
        .request((signal) => idxIntrospect(again, { signal }), REPEAT)
        .catch((failure: unknown) => refuse(failure, messages.current?.unavailable))
      const asked = proven.current
      setOq(again)
      showIdx(next, 'back')
      forget()
      if (asked) throw new Refusal({ text: next.ui.messages.incomplete, place: 'box' })
      return
    }
    if (proven.current) keepAccount(rememberMe ? provenAs.current : null)
    const to = url
    return attempt.leaving(
      () => show(() => setDestination(to)),
      () => go(to),
      // Already signed in when the page opened: one application handing over to the next, nothing to confirm.
      { atOnce: !proven.current },
    )
  }

  /** A signed-in user whose required second factor is not set up yet gets the setup card first. */
  const afterSignIn: Task = async (attempt) => {
    const view = await attempt
      .request((signal) => apiFetch<EnrollmentView>('/api/mfa/enrollment', { signal }))
      .catch((cause: unknown) => {
        if (cause instanceof ApiError && cause.status < 500) return null
        throw cause
      })
    if (view?.mustEnroll) {
      queryClient.setQueryData(enrollmentQuery.queryKey, view)
      await attempt.answered()
      show(() => setEnrolling(true))
      return
    }
    return attempt.next(finish)
  }

  // Setting a method up completes the requirement: carry on with the sign-in, once its dialog is closed. It may
  // still show backup codes, which are never shown again.
  useEffect(() => {
    if (enrolling && !enrollKind && enrollment.data && !enrollment.data.mustEnroll) {
      show(() => setIdx(null))
      attempts.start('load', finish)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enrolling, enrollKind, enrollment.data])

  // ── The steps ────────────────────────────────────────────────────────────────────────────────────

  /**
   * What the request says about the device: a Fingerprint event (single use, and a billed identification, so every
   * try needs its own and only once the credential is in hand), or in the server's fallback the open-source id.
   * It has its own limit, so it is not timed.
   */
  function deviceEvent(attempt: Attempt, action: string, email?: string) {
    return attempt.untimed(() => deviceProof(fingerprintConfig, action, email), fingerprintConfig ? CHECKING_DEVICE : null)
  }

  const passkey: Task = async (attempt) => {
    const failed = messages.current?.passkey_failed
    const optionsJSON = await attempt
      .request((signal) => apiFetch<Parameters<typeof startAuthentication>[0]['optionsJSON']>('/api/auth/passkey/generate-authenticate-options', { signal }))
      .catch((cause: unknown) => refusePasskey(cause))
    // Loading the agent costs nothing; it warms up while the dialog is open, and a dialog given up costs no identification.
    prepareDeviceCheck(fingerprintConfig)
    // The time in the browser's dialog is the person's.
    const { clientExtensionResults: _, ...response } = await attempt.untimed(() => startAuthentication({ optionsJSON })).catch((cause: unknown) => {
      if (cause instanceof Abandoned) throw cause
      passOver('passkey')
      throw new Refusal({ text: failed ?? '', place: 'box' })
    })
    const proof = await deviceEvent(attempt, 'login.passkey')
    const answer = await attempt
      .request((signal) =>
        apiFetch<{ stepUpChallenge?: StepUpRequirement } | null>('/api/auth/passkey/verify-authentication', {
          method: 'POST',
          signal,
          body: JSON.stringify({
            response,
            ...(proof ? { fingerprint: proof } : {}),
            ...(rememberMe === undefined ? {} : { rememberMe }),
          }),
        }),
      )
      .catch((cause: unknown) => refusePasskey(cause))
    signedIn.current = true
    proven.current = true
    // The passkey says who it was, whatever was typed before it.
    provenAs.current = rememberMe
      ? await attempt.untimed(() => apiFetch<AuthSession | null>('/api/auth/get-session', { signal: AbortSignal.timeout(ROLE_LIMIT_MS) }).then((session) => session?.user.email ?? null, () => null))
      : null
    rememberPasskeyWorked()
    setPasskeyWorked(true)
    // A new or risky device: signed in, but a second factor is owed before any app opens.
    const owed = answer?.stepUpChallenge
    if (owed?.required) {
      await attempt.answered()
      show(() => setStepUp(owed.ui))
      return
    }
    return attempt.next(afterSignIn)
  }

  /** On to an outside service. The person comes back signed in, at the address this sign-in began with. */
  const federate = (provider: FederationProvider): Task => async (attempt) => {
    const returnTo = authorizeAddress(oq ?? '')
    const address = federationStart(provider, returnTo)
    await attempt
      .request((signal) => checkFederationStart(address, signal))
      .catch((cause: unknown) => {
        if (!(cause instanceof ApiError) || cause.status === 429 || clientUnidentified(cause)) return refuse(cause, undefined)
        passOver('federation')
        throw new Refusal({ text: cause.status === 404 ? FEDERATION_GONE : FEDERATION_DOWN, place: 'box' })
      })
    rememberReturn(returnTo)
    go(address)
    return attempt.hold()
  }

  /**
   * The browser asks for the card's certificate, which takes the person's time, and the answer carries the
   * session. Opening the address instead would show a refused card as a page of code.
   */
  const smartCard: Task = async (attempt) => {
    const returnTo = authorizeAddress(oq ?? '')
    await attempt
      .untimed(() => checkFederationStart(smartCardStart(returnTo), attempt.signal))
      .catch((cause: unknown) => {
        if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429 || clientUnidentified(cause)) return refuse(cause, undefined)
        throw new Refusal({ text: SMART_CARD_REFUSED, place: 'box' })
      })
    go(returnTo)
    return attempt.hold()
  }

  function refusePasskey(cause: unknown): never {
    if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429 || clientUnidentified(cause)) return refuse(cause, undefined)
    passOver('passkey')
    const byPlace = (cause.body as { code?: unknown } | null)?.code === 'location_denied' || cause.message.includes('location')
    throw new Refusal(
      byPlace
        ? { text: messages.current?.location_denied ?? '', place: 'box', code: 'location_denied', trace: cause.trace }
        : { text: messages.current?.passkey_failed ?? '', place: 'box' },
    )
  }

  /** The credential held: the second factor it still owes, or on to the end. */
  async function letIn(
    attempt: Attempt,
    challenge: (Pick<StepUpRequirement, 'ui'> & Partial<Pick<StepUpRequirement, 'trustable'>>) | null,
    password: string | null = null,
    names?: (password: string) => Promise<void>,
  ): Promise<Outcome> {
    signedIn.current = true
    proven.current = true
    provenAs.current = identifier
    if (challenge) {
      const offer = (administrator: boolean) =>
        mayOfferTrust({ trustable: challenge.trustable, fingerprint: fingerprintConfig, passwordHeld: Boolean(password), administrator })
      const offered = offer(false) && offer(await isAdministrator(attempt))
      await attempt.answered()
      show(() => setStepUp(challenge.ui))
      if (password && (offered || names)) {
        hold(password, true)
        if (held.current) held.current.names = names
        if (offered) setTrust(false)
      }
      return
    }
    return attempt.next(afterSignIn)
  }

  /** The new session's own role, which the server tells it. Not being able to tell, or not in time, is a no. */
  function isAdministrator(attempt: Attempt): Promise<boolean> {
    return attempt.untimed(() =>
      apiFetch<AuthSession | null>('/api/auth/get-session', { signal: AbortSignal.timeout(ROLE_LIMIT_MS) }).then(canOpenAdminConsole, () => false),
    )
  }

  /** The second factor is through: trust this browser if that was chosen, and finish whatever comes of it. */
  const afterSecond: Task = async (attempt) => {
    const kept = held.current
    drop()
    // First the other sign-in names, so that trusting this browser finds nothing left to add.
    if (kept?.names) await attempt.untimed(() => kept.names!(kept.password).catch(() => undefined))
    if (kept?.trust) {
      const eventId = () => fingerprintEventId(fingerprintConfig, 'trust.device')
      await attempt.untimed(() => trustThisBrowser({ password: kept.password, eventId, signal: attempt.signal }), TRUSTING)
    }
    return attempt.next(finish)
  }

  /** One whole password exchange, with the one-time code when there is one. */
  async function tryPassword(attempt: Attempt, password: () => string, authenticatorCode?: string): Promise<OpaqueSignInResult> {
    password()
    if (import.meta.env.DEV && (debug?.server?.answers(authenticatorCode === undefined ? 'password' : 'otp'))) {
      return debug.server.signIn((request) => attempt.request(request), authenticatorCode !== undefined)
    }
    // Asked for once the password has proved right here: a wrong one costs no identification.
    const device = () => deviceEvent(attempt, 'login.password', identifier)
    return opaqueSignIn(identifier, password(), { send: (request) => attempt.request(request), deviceProof: device, rememberMe, authenticatorCode })
      .catch((cause: unknown) => (clientUnidentified(cause) ? refuse(cause, undefined) : Promise.reject(cause)))
  }

  function refusePassword(result: OpaqueSignInResult, message: keyof IdxUiMessages): never {
    throw new Refusal({
      text: result.status === 'rate_limited' && result.message ? result.message : messages.current?.[message] ?? '',
      place: 'box',
      focus: true,
      wait: result.status === 'rate_limited' ? result.retryAfter : null,
      ...('trace' in result ? { code: result.status === 'denied' ? 'access_denied' : 'location_denied', trace: result.trace } : {}),
    })
  }

  /** Back from the one-time code to the password, with the reason under it. */
  async function passwordAgain(attempt: Attempt, reason: RefusalDetail): Promise<Outcome> {
    if (!idx) return
    let next: IdxState
    try {
      next = await attempt.request((signal) => idxChallenge(idx.stateHandle, PASSWORD_STEP, signal), REPEAT)
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) return startOver(attempt, identifier)
      return refuse(cause, messages.current?.unavailable)
    }
    showIdx(next, 'back')
    throw new Refusal(reason)
  }

  /** Asks for a code. Not repeated by itself when slow: every request is another message. */
  async function sendCode(attempt: Attempt, to: Parameters<typeof idxSendCode>[1]): Promise<Outcome> {
    if (!idx) return
    let next: IdxState
    try {
      next = await attempt.request((signal) => idxSendCode(idx.stateHandle, to, signal))
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) return startOver(attempt, identifier)
      if (cause instanceof ApiError && (cause.body as { code?: unknown } | null)?.code === 'last4_mismatch') {
        setValues({})
        throw new Refusal({ text: cause.message, place: 'box', focus: true })
      }
      return refuse(cause, messages.current?.unavailable)
    }
    await attempt.answered()
    showIdx(next)
    if (!to) return { note: next.ui.messages.code_sent_again }
  }

  const verifyCode = (stateHandle: string, code: string, channel: IdxIcon): Task => async (attempt) => {
    if (attempt.retried) {
      // A code works once. When the answer to the right one was lost, this browser is signed in by now.
      const open = await attempt
        .request((signal) => apiFetch<{ required: boolean; ui?: StepUpUi }>('/api/security/step-up/challenge', { signal }))
        .catch((cause: unknown) => {
          if (cause instanceof ApiError && cause.status < 500) return null
          throw cause
        })
      if (open) return letIn(attempt, open.required && open.ui ? { ui: open.ui } : null)
    }
    const proof = await deviceEvent(attempt, 'login.code', identifier)
    let owed: Awaited<ReturnType<typeof idxVerifyCode>>
    try {
      owed = await attempt.request((signal) => idxVerifyCode(stateHandle, code, { fingerprint: proof, rememberMe, signal }))
    } catch (cause) {
      if (cause instanceof ApiError && cause.codeLocked) setValues({})
      if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429 || clientUnidentified(cause)) return refuse(cause, undefined)
      if (cause.status === 401) return startOver(attempt, identifier)
      setValues({})
      const about = (cause.body as { code?: unknown } | null)?.code
      if (about === 'code_invalid') throw new Refusal({ text: messages.current?.code_invalid ?? '', place: 'box', focus: true })
      passOver(channel)
      const byPlace = about === 'location_denied'
      throw new Refusal({
        text: byPlace ? (messages.current?.location_denied ?? '') : cause.message,
        place: 'box',
        ...(byPlace || about === 'denied' ? { code: byPlace ? 'location_denied' : 'access_denied', trace: cause.trace } : {}),
      })
    }
    return letIn(attempt, owed)
  }

  const shareLocation: Task = async (attempt) => {
    const position = await attempt.untimed(currentPosition).catch((cause: unknown) => {
      if (cause instanceof Abandoned) throw cause
      return positionOutcome(cause)
    })
    let outcome: ShareOutcome
    if (typeof position === 'string') {
      outcome = position
    } else {
      const eventId = await attempt.untimed(() => positionEventId(fingerprintConfig), fingerprintConfig ? CHECKING_DEVICE : null)
      outcome = await attempt.request((signal) => sendPosition(position, eventId, signal))
    }
    if (outcome === 'ok') return first(attempt, 'forward')
    if (outcome === 'clock') throw new Refusal({ text: CLOCK_WRONG, place: 'box' })
    const key = { outside: 'location_outside', inaccurate: 'location_inaccurate', blocked: 'location_blocked', rate_limited: 'rate_limited', unavailable: 'unavailable' } as const
    throw new Refusal({ text: messages.current?.[key[outcome]] ?? '', place: 'box' })
  }

  /** The primary button of the step, or Enter in its field. */
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!idx || (missing && !(state.key === submitKey && (state.stage === 'waiting' || state.stage === 'failed')))) return
    const { stateHandle, ui: { action } } = idx
    attempts.press(submitKey, () => {
      if (action === 'identify') {
        const email = normalizeIdentifier(values.identifier ?? '')
        setIdentifier(email)
        attempts.start('submit', (attempt) => idxStep(attempt, (signal) => identified(stateHandle, email, signal), email))
      } else if (action === 'passkey') {
        attempts.start('submit', passkey)
      } else if (action === 'share-location') {
        attempts.start('submit', shareLocation)
      } else if (action === 'send-code') {
        const channel = idx.ui.badge ?? 'email'
        const last4 = values.last4
        attempts.start(submitKey, (attempt) => sendCode(attempt, { channel, ...(last4 ? { last4 } : {}) }))
      } else if (action === 'verify-code') {
        attempts.start(submitKey, verifyCode(stateHandle, values.code ?? '', idx.ui.badge ?? 'email'))
      } else if (action === 'opaque-password') {
        // The form is emptied before the device agent first loads: it is third-party code in this
        // origin and must not find the password in the page. It is never put back; until the server
        // has answered, a retry finds it here, for a minute at most.
        let secret: string | null = values.passcode ?? ''
        setValues({})
        const forget = () => {
          secret = null
          clearTimeout(timer)
        }
        const timer = setTimeout(forget, SECRET_KEPT_MS)
        attempts.start('submit', async (attempt) => {
          const typed = () => {
            if (!secret) throw new Refusal({ text: TYPE_AGAIN, place: 'note', focus: true })
            return secret
          }
          const result = await tryPassword(attempt, typed)
          if (result.status === 'ok') return letIn(attempt, result.stepUp, secret, result.afterChallenge)
          passOver('password')
          if (result.status !== 'authenticator_required') refusePassword(result, result.status)
          const password = typed()
          await idxStep(attempt, (signal) => idxChallenge(stateHandle, AFTER_PASSWORD_STEP, signal), identifier, () => {
            hold(password, result.passwordHeld)
          })
        }, forget)
      } else if (action === 'authenticator-code') {
        const code = values.authenticatorCode ?? ''
        attempts.start(submitKey, async (attempt) => {
          const kept = held.current
          if (!kept) return passwordAgain(attempt, { text: TYPE_AGAIN, place: 'note', focus: true })
          const result = await tryPassword(attempt, () => kept.password, code)
          if (result.status === 'ok') return letIn(attempt, result.stepUp, kept.password, result.afterChallenge)
          setValues({})
          if (result.status !== 'invalid_credentials') refusePassword(result, result.status === 'authenticator_required' ? 'unavailable' : result.status)
          // The server does not say which of the two was wrong. Only a password it accepted before is known to be right.
          if (kept.right) throw new Refusal({ text: messages.current?.authenticator_invalid ?? '', place: 'box', focus: true })
          return passwordAgain(attempt, { text: messages.current?.invalid_pair ?? '', place: 'box', focus: true })
        })
      }
    })
  }

  function runAlternative(alternative: Pick<IdxUiAlternative, 'action'>) {
    if (!idx) return
    const { stateHandle } = idx
    const { action } = alternative
    attempts.start(action, async (attempt) => {
      if (action === 'passkey') return passkey(attempt)
      if (action === 'request-link') {
        try {
          await attempt.request((signal) => idxRequestLink(stateHandle, signal))
        } catch (cause) {
          if (cause instanceof ApiError && cause.status === 401) return startOver(attempt, identifier)
          return refuse(cause, messages.current?.link_unavailable)
        }
        await attempt.answered()
        return { note: messages.current?.link_sent ?? '' }
      }
      if (action === 'resend-code') return sendCode(attempt, null)
      // An exempt account can sign in from anywhere; the server decides at the end.
      if (action === 'skip-location') return first(attempt, 'forward', true)
      // Going another way: the list then recommends the next method.
      if (action === 'switch-method') {
        if (idx.ui.badge) passOver(idx.ui.badge)
        return idxStep(attempt, (signal) => idxChallenge(stateHandle, undefined, signal))
      }
      return leave(attempt)
    })
  }

  /** Back to the first step to use another account. The one this browser kept is not wanted any more. */
  const leave: Task = async (attempt) => {
    drop()
    keepAccount(null)
    setKeepSignedIn(false)
    await signOut(attempt)
    await first(attempt)
    forget()
  }

  /** The debug panel puts a step on the screen, as if everything before it had happened. */
  function openStep({ screen: step, second, enroll, signedIn: byNow = false, passwordRight, provider, then }: DebugStep) {
    attempts.dispose()
    forget()
    setLate(true)
    setDestination(null)
    setIdentifier(step.identifier ?? '')
    signedIn.current = proven.current = byNow
    showIdx(step)
    if (second) setStepUp(second)
    if (enroll) {
      queryClient.removeQueries({ queryKey: enrollmentQuery.queryKey })
      setEnrolling(true)
    }
    if (provider !== undefined) {
      setMatch(provider)
      queryClient.setQueryData(federationProvidersQuery.queryKey, provider ? [provider] : [])
    }
    if (step.ui.action === 'authenticator-code') hold('debug', passwordRight === true)
    if (then === 'load') setIdx(null)
    if (then) attempts.start('load', then === 'load' ? load : finish)
  }
  useEffect(() => {
    if (!import.meta.env.DEV || !debug) return
    debug.publish({
      step: destination ? 'done' : !idx || (state.key === 'load' && state.stage !== 'idle') ? 'load' : enrolling ? 'enroll' : stepUp ? 'second' : 'idx',
      action: idx?.ui.action ?? null,
      account: identifier,
      request: oq ?? '',
      state,
      open: openStep,
    })
  })
  useEffect(() => () => {
    if (import.meta.env.DEV) debug?.publish(null)
  }, [])

  // The wrong details are gone from the field; the cursor goes back there.
  const { refusal } = state
  useEffect(() => {
    if (refusal?.focus) document.querySelector<HTMLElement>('.auth-step input:not([type=hidden])')?.focus()
  }, [refusal])

  // ── The screen ───────────────────────────────────────────────────────────────────────────────────

  const controls = { state, attempts }
  const busy = isBusy(state)
  const organization = loginConfig?.organization
  const shell = {
    organization,
    app,
    state,
    step: screen.step,
    direction: screen.direction,
    entered: screen.step > 1,
    status: <AttemptStatus state={state} />,
  }
  const signInTitle = app?.signInTitle ?? '로그인'
  /** The pill's way to another account; `control` sits where the server's own way back would. */
  const change = (control: string, task: Task) => (
    <ActionButton
      {...controls}
      name={control}
      label="변경"
      type="button"
      variant="link"
      size="sm"
      // Always underlined here (Noon's link shows its line on hover), with a larger area to touch than its two letters.
      className="relative shrink-0 text-[13px] text-ink-2 decoration-current! after:absolute after:-inset-2.5 hover:text-ink focus-visible:shadow-(--focus-ring)!"
      aria-label={state.key === control && state.stage !== 'idle' ? undefined : '계정 변경'}
      onPress={() => attempts.start(control, task)}
    />
  )

  if (destination && (late || screen.step > 1)) {
    return (
      <SignInShell
        {...shell}
        title={ENTERING.title}
        description={ENTERING.description}
        status={
          <p role="status" className="text-center text-[13px] text-ink-2">
            {state.stage === 'stuck' ? (
              <span className="auth-say inline-block">
                화면이 넘어가지 않나요?{' '}
                <Button type="button" variant="link" size="sm" className="relative h-auto px-0 text-[13px] text-ink decoration-current! after:absolute after:-inset-2.5" onClick={() => go(destination)}>
                  직접 열기
                </Button>
              </span>
            ) : null}
          </p>
        }
      >
        <EnteringSpinner />
      </SignInShell>
    )
  }

  // The first load, and finishing where no control was pressed: nothing to press but a retry.
  if (!idx || (state.key === 'load' && state.stage !== 'idle')) {
    if (!late && !stepUp && !enrolling && state.stage !== 'failed') return <AuthWait />
    return (
      <SignInShell {...shell} title={signInTitle} description={state.stage === 'idle' || organization === undefined ? undefined : `${organization.name} 계정을 사용하세요`}>
        {state.retried || !busy ? (
          <ActionButton {...controls} name="load" label="다시 시도하기" type="button" size="lg" className="mt-2 w-full" onPress={() => attempts.start('load', load)} />
        ) : null}
      </SignInShell>
    )
  }

  // Sentences of their own from the server, so the destination stands in front of them as one too.
  const goingTo = app ? `${app.name}에 로그인하고 있어요.` : undefined

  if (enrolling) {
    const view: EnrollmentView | undefined = enrollment.data
    const options = (view?.methods ?? []).flatMap(({ key, state: ready, signIn }) =>
      ready === 'available' && signIn && key !== 'duo' ? [{ ...signIn, id: key, icon: SETUP_ICONS[signIn.icon], onPress: () => setEnrollKind(key) }] : [],
    )
    return (
      <SignInShell
        {...shell}
        title={view?.signIn.title}
        destination={goingTo}
        description={view?.signIn.description}
        account={identifier ? { identifier, action: change('leave', leave) } : undefined}
      >
        {view ? (
          <>
            {options.length > 0 ? (
              // The server lists them best first.
              <MethodList {...controls} methods={options} recommended={options[0]!.id} />
            ) : (
              <Alert>
                <AlertDescription>지금 설정할 수 있는 방법이 없어요. 관리자에게 문의하세요.</AlertDescription>
              </Alert>
            )}
            {/* A passkey sign-in never asked for an address: without the pill, the way back stays a link. */}
            {identifier ? null : (
              <AuthLinks>
                <AuthLink {...controls} name="leave" label={view.signIn.back} onPress={() => attempts.start('leave', leave)} />
              </AuthLinks>
            )}
            <EnrollmentDialogs view={view} kind={enrollKind} onClose={() => setEnrollKind(null)} />
          </>
        ) : null}
      </SignInShell>
    )
  }

  if (stepUp) {
    const cancel = stepUp.alternatives.find((alternative) => alternative.action === 'cancel')
    // A passkey sign-in never asked for an address: without the pill, the way back stays a link.
    const links = identifier ? [] : stepUp.alternatives
    const clientId = new URLSearchParams(oq ?? '').get('client_id')
    return (
      <SignInShell
        {...shell}
        title={stepUp.title}
        backdrop={false}
        destination={goingTo}
        description={stepUp.description}
        account={identifier ? { identifier, action: cancel ? change('leave', leave) : undefined } : undefined}
      >
        <TwoFactorForm
          ui={stepUp}
          onVerified={afterSecond}
          choice={
            trust === null ? null : (
              <Field orientation="horizontal" data-slot="trust-browser" className="pl-1.5">
                <Checkbox
                  id="trust-browser"
                  checked={trust}
                  aria-disabled={busy || undefined}
                  aria-describedby="trust-browser-hint"
                  onCheckedChange={(checked) => {
                    if (busy) return
                    if (held.current) held.current.trust = checked === true
                    setTrust(checked === true)
                  }}
                />
                <FieldContent>
                  <FieldLabel htmlFor="trust-browser">이 브라우저를 30일간 신뢰하기</FieldLabel>
                  <FieldDescription id="trust-browser-hint">본인 기기에서만 선택하세요.</FieldDescription>
                </FieldContent>
              </Field>
            )
          }
          shared={[state, attempts]}
          alreadyDone={async (signal) => {
            // The account's own challenge first, then what this application asks for.
            const open = (subject: string) => apiFetch<{ required: boolean }>(`/api/security/step-up/challenge${subject}`, { signal })
            try {
              return !(await open('')).required && !(await open(`?subject=${encodeURIComponent(`oidc:${clientId}`)}`)).required
            } catch (cause) {
              if (cause instanceof ApiError && cause.status < 500) return false
              throw cause
            }
          }}
        />
        {links.length > 0 ? (
          <AuthLinks>
            {links.map((alternative) => (
              <AuthLink {...controls} key={alternative.action} name="leave" label={alternative.label} onPress={() => attempts.start('leave', leave)} />
            ))}
          </AuthLinks>
        ) : null}
      </SignInShell>
    )
  }

  const { ui } = idx
  // A code cooldown must leave the password and other accounts usable.
  const submitKey = ui.action === 'send-code' || ui.action === 'verify-code' || ui.action === 'authenticator-code'
    ? `${ui.action}:${screen.step}` : 'submit'
  const account = idx.identifier
  // Beside a known account the pill's "변경" is the way back; without one the server's own link stays.
  const cancel = account ? ui.alternatives.find((alternative) => alternative.action === 'cancel') : undefined
  const alternatives = ui.alternatives.filter((alternative) => alternative !== cancel)
  const before = alternatives.filter((alternative) => alternative.placement === 'before')
  const after = alternatives.filter((alternative) => alternative.placement === 'after')
  // The first step says which application is being opened; later steps name themselves and keep it in the line under.
  const later = ui.action !== 'identify'
  const missing = ui.fields.some((field) => {
    const value = (values[field.name] ?? '').trim()
    return field.required && (DIGITS[field.kind] ? value.length !== DIGITS[field.kind] : !value)
  })
  const button = (alternative: IdxUiAlternative) => (
    <ActionButton
      {...controls}
      key={alternative.action}
      name={alternative.action}
      icon={alternative.icon ? ICONS[alternative.icon] : undefined}
      label={alternative.label}
      type="button"
      variant="outline"
      size="lg"
      className="w-full"
      onPress={() => runAlternative(alternative)}
    />
  )
  const keepChoice = rememberMe === undefined ? null : (
    <label data-slot="keep-signed-in" className="flex w-fit cursor-pointer items-center gap-2.5 pl-1.5 text-sm text-ink">
      <Checkbox
        checked={keepSignedIn}
        aria-disabled={busy || undefined}
        aria-describedby="keep-signed-in-hint"
        onCheckedChange={(checked) => {
          if (busy) return
          // A passkey still on its way carries the old choice.
          if (state.key === 'passkey') attempts.abandon()
          setKeepSignedIn(checked === true)
        }}
      />
      로그인 상태 유지
      <span id="keep-signed-in-hint" className="sr-only" aria-hidden="true">공용 기기에서는 선택하지 마세요.</span>
    </label>
  )
  if (import.meta.env.DEV && AppPreview && appOpen) {
    return (
      <Suspense fallback={<AuthWait />}>
        <AppPreview
          shell={{ organization, app, step: screen.step }}
          account={account ? { identifier: account, action: cancel ? change('cancel', leave) : undefined } : undefined}
          state={state}
          onLeave={(failed) => {
            attempts.abandon()
            if (failed) passOver('app')
            show(() => undefined, 'back')
          }}
        />
      </Suspense>
    )
  }

  const offered = [
    ...(match && ui.options.length > 0
      ? [{
          id: `federation:${match.slug}`,
          kind: 'federation' as const,
          icon: <Building2Icon />,
          label: `${shortName(match.name)} 계정`,
          description: '이 이메일 도메인은 이 계정으로 로그인해요',
          proceed: `${shortName(match.name)} 계정으로 계속`,
          onPress: () => attempts.start(methodName(`federation:${match.slug}`), federate(match)),
        }]
      : []),
    ...ui.options.map((option) => ({
      ...option,
      kind: option.icon,
      icon: ICONS[option.icon],
      proceed: PROCEED[option.icon],
      onPress: () => attempts.start(methodName(option.id), (attempt) => idxStep(attempt, (signal) => idxChallenge(idx.stateHandle, option.id, signal))),
    })),
  ]
  const methods =
    import.meta.env.DEV && appPreview && offered.length > 0
      ? [{ ...APP_METHOD, icon: <BrandMark className="size-4.5" />, onPress: () => { attempts.abandon(); show(() => setAppOpen(true)) } }, ...offered]
      : offered
  const recommended = recommendedMethod<(typeof offered)[number] | (typeof methods)[number]>(methods, { passkeyWorked, passedOver })
  const outside = later ? [] : providers
  const card = !later && extras?.smartCard === true
  const separator = ui.separator ?? (outside.length > 0 || card ? '또는' : undefined)
  // A step the server thinks is the only one still has the service beside it.
  const back: IdxUiAlternative[] = match && later && ui.options.length === 0 && ui.action !== 'share-location' && !ui.alternatives.some((alternative) => alternative.action === 'switch-method')
    ? [{ label: '다른 방법으로 확인', action: 'switch-method', placement: 'after', variant: 'link' }]
    : []
  const links = [...back, ...after.filter((alternative) => alternative.variant === 'link')]

  return (
    <SignInShell
      {...shell}
      shortStatus={Boolean(recommended)}
      title={later ? ui.title : signInTitle}
      destination={later && app ? `${app.name}에 로그인하려면` : undefined}
      description={later ? ui.description : organization ? `${organization.name} 계정을 사용하세요` : undefined}
      account={account ? { identifier: account, action: cancel ? change('cancel', leave) : undefined } : undefined}
    >
      {before.map(button)}
      {outside.map((provider) => (
        <ActionButton
          {...controls}
          key={provider.loginUrl}
          name={`federation:${provider.loginUrl}`}
          icon={<Building2Icon />}
          label={`${shortName(provider.name)} 계정으로 계속하기`}
          type="button"
          variant="outline"
          size="lg"
          className="w-full"
          onPress={() => attempts.start(`federation:${provider.loginUrl}`, federate(provider))}
        />
      ))}
      {card ? (
        <ActionButton
          {...controls}
          name="smart-card"
          icon={<IdCardIcon />}
          label="스마트카드로 계속하기"
          type="button"
          variant="outline"
          size="lg"
          className="w-full"
          onPress={() => attempts.start('smart-card', smartCard)}
        />
      ) : null}
      {separator ? <FieldSeparator>{separator}</FieldSeparator> : null}

      {recommended ? <MethodList {...controls} methods={methods} recommended={recommended.id} /> : null}

      {/* A step without a field of its own, reached by the kept email. */}
      {kept && !ui.submit ? keepChoice : null}

      {ui.submit ? (
        <form onSubmit={submit} noValidate>
          {ui.action === 'opaque-password' ? (
            /* Lets password managers pair the saved credential with this email. */
            <input type="hidden" name="username" autoComplete="username" value={identifier} readOnly />
          ) : null}
          <FieldGroup>
            {ui.fields.map((field, index) => (
              <ServerField
                key={field.name}
                field={field}
                first={index === 0}
                // One field under the step's own title ("비밀번호 입력") needs no second visible label.
                quietLabel={later && ui.fields.length === 1}
                value={values[field.name] ?? ''}
                describedBy={refusal?.place === 'box' ? ALERT_ID : undefined}
                locked={busy}
                onChange={(value) => {
                  // Other details than the ones on their way: their answer no longer counts.
                  attempts.abandon()
                  setValues((current) => ({ ...current, [field.name]: value }))
                }}
              />
            ))}
            {!later || kept ? keepChoice : null}
            <Field>
              <ActionButton {...controls} name={submitKey} label={ui.submit.label} type="submit" size="lg" className="w-full" empty={missing} />
            </Field>
          </FieldGroup>
        </form>
      ) : null}

      {after.filter((alternative) => alternative.variant !== 'link').map(button)}
      {links.length > 0 || (!later && extras?.registration) ? (
        <AuthLinks>
          {!later && extras?.registration ? (
            <Button asChild variant="link" size="sm" className="h-8 text-[13px] text-ink-2 hover:text-ink">
              <Link to="/register">계정 만들기</Link>
            </Button>
          ) : null}
          {links.map((alternative) => (
            <AuthLink {...controls} key={alternative.action} name={alternative.action} label={alternative.label} onPress={() => runAlternative(alternative)} />
          ))}
        </AuthLinks>
      ) : null}
    </SignInShell>
  )
}

/** The quiet ways out of a step, centred under it in one column. */
function AuthLinks({ children }: { children: ReactNode }) {
  return <div className="flex flex-col items-center gap-0.5">{children}</div>
}

function AuthLink(props: Omit<ComponentProps<typeof ActionButton>, 'variant' | 'size' | 'type'>) {
  return <ActionButton type="button" variant="link" size="sm" className="h-8 text-[13px] text-ink-2 hover:text-ink" {...props} />
}

/** Fields of single digits, one box each. */
const DIGITS: Partial<Record<IdxUiField['kind'], number>> = { code: 6, last4: 4 }

function ServerField({
  field,
  first,
  quietLabel,
  value,
  describedBy,
  locked,
  onChange,
}: {
  field: IdxUiField
  /** The one the cursor starts in. */
  first: boolean
  quietLabel: boolean
  value: string
  describedBy?: string
  /** Read-only while a request runs: unlike `disabled`, that keeps the focus where it is. */
  locked: boolean
  onChange: (value: string) => void
}) {
  const [visible, setVisible] = useState(false)
  const id = `field-${field.name}`
  const password = field.kind === 'password'
  const digits = DIGITS[field.kind]
  const common = {
    id,
    autoComplete: field.autocomplete,
    autoFocus: first,
    required: field.required,
    readOnly: locked,
    'aria-describedby': describedBy ?? (field.hint ? `${id}-hint` : undefined),
    value,
    onChange: (event: { target: { value: string } }) => onChange(event.target.value),
  }

  return (
    <Field>
      <FieldLabel htmlFor={id} className={quietLabel ? 'sr-only' : undefined}>
        {field.label}
      </FieldLabel>
      {digits ? (
        <InputOTP {...common} onChange={onChange} maxLength={digits} inputMode="numeric" pattern="^[0-9]*$">
          <InputOTPGroup>
            {Array.from({ length: digits }, (_, index) => <InputOTPSlot key={index} index={index} />)}
          </InputOTPGroup>
        </InputOTP>
      ) : password ? (
        <InputGroup>
          <InputGroupInput {...common} type={visible ? 'text' : 'password'} placeholder={quietLabel ? field.label : undefined} />
          <InputGroupAddon align="inline-end">
            <InputGroupButton
              size="icon-sm"
              className="size-9 rounded-full text-ink-3 hover:text-ink"
              aria-label={visible ? '비밀번호 숨기기' : '비밀번호 보기'}
              aria-pressed={visible}
              onClick={() => setVisible((current) => !current)}
            >
              {visible ? <EyeOffIcon /> : <EyeIcon />}
            </InputGroupButton>
          </InputGroupAddon>
        </InputGroup>
      ) : (
        <Input {...common} type={field.kind === 'identifier' ? 'text' : 'email'} inputMode={field.kind === 'identifier' ? 'text' : 'email'} autoCapitalize="off" spellCheck={false} placeholder={field.kind === 'identifier' ? undefined : 'name@example.com'} />
      )}
      {field.hint ? <FieldDescription id={`${id}-hint`}>{field.hint}</FieldDescription> : null}
    </Field>
  )
}
