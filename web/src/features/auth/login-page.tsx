import { startAuthentication } from '@simplewebauthn/browser'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { EyeIcon, EyeOffIcon, KeyRoundIcon, RectangleEllipsisIcon } from 'lucide-react'
import { lazy, Suspense, useEffect, useRef, useState, type ComponentProps, type FormEvent, type ReactNode } from 'react'
import { BrandMark } from '@/components/brand-mark'
import { AuthWait, SignInShell, type AuthMotion } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldGroup, FieldLabel, FieldSeparator } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group'
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemTitle,
} from '@/components/ui/item'
import { EnrollmentDialogs } from '@/features/security/mfa-section'
import { ApiError, apiFetch } from '@/lib/api'
import { appBrandQuery, type AppBrand } from '@/lib/app-brand'
import { Abandoned, isBusy, Refusal, SLOW_AFTER, type Attempt, type Outcome, type Task } from '@/lib/attempt'
import type { AuthSession } from '@/lib/auth-client'
import {
  consumeStashedLoginError,
  federationStartAddress,
  fetchFederationProviders,
  fetchSamlFederationProviders,
  fetchSmartCardStatus,
  fetchPublicRegistrationStatus,
  lookupSamlFederationProvider,
  type PublicSamlFederationProvider,
  loginRedirectErrorMessage,
  lookupFederationProvider,
  type PublicFederationProvider,
} from '@/lib/federation'
import { fingerprintEventId, loginConfigQuery, type LoginConfig } from '@/lib/fingerprint'
import { authorizeAddress, freshSignedRequest, signInAgain } from '@/lib/fresh-request'
import {
  idxChallenge,
  idxIdentify,
  idxIntrospect,
  idxRequestLink,
  type IdxIcon,
  type IdxState,
  type IdxUiAlternative,
  type IdxUiField,
  type IdxUiMessages,
} from '@/lib/idx'
import { currentPosition, positionOutcome, sendPosition } from '@/lib/location'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { normalizeIdentifier, opaqueSignIn } from '@/lib/opaque'
import { passkeyWorkedHere, recommendedMethod, rememberPasskeyWorked, type MethodKind } from '@/lib/recommend'
import type { StepUpUi } from '@/lib/step-up'
import { useAttempts } from '@/lib/use-attempts'
import { ActionButton, ALERT_ID, AttemptStatus, MethodList, methodName, SignedInList } from './attempt-controls'
import { APP_METHOD, appPreviewOn } from './app-preview/app-method'
import { TwoFactorForm } from './two-factor-form'

/** Screens for a WorkPass app that does not exist yet; never part of a production build (app-preview/app-method.ts). */
const appPreview = import.meta.env.DEV && appPreviewOn()
const AppPreview = import.meta.env.DEV ? lazy(() => import('./app-preview/app-preview')) : null

const ICONS: Record<IdxIcon, ReactNode> = {
  password: <RectangleEllipsisIcon />,
  passkey: <KeyRoundIcon />,
}

/** The second-factor screen an app's access policy asks for, when the server sent one. */
function appChallenge(body: unknown): StepUpUi | null {
  const { ui, requiredMethods } = (body ?? {}) as { ui?: StepUpUi; requiredMethods?: string[] }
  if (!ui || !Array.isArray(ui.methods) || ui.methods.length === 0) return null
  // An approval on another device is recorded as an authenticator-app proof, so it counts only where that does.
  return { ...ui, push: !requiredMethods || requiredMethods.includes('totp') }
}

const PROCEED: Record<IdxIcon, string> = { password: '비밀번호로 계속', passkey: '패스키로 계속' }

const CHECKING_DEVICE = '기기를 확인하는 중이에요…'
const STARTED_OVER = '시간이 지나 처음부터 다시 시작했어요.'
const TYPE_AGAIN = '안전을 위해 비밀번호를 지웠어요. 다시 입력해 주세요.'

/** How long a typed password is kept for its retry. After that the person types it again. */
const SECRET_KEPT_MS = 60_000
/** The first page load shows its card only when it takes longer than this. */
const QUIET_MS = 400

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
  const search = useSearch({ from: '/login' })
  const { oq: routeRequest } = search
  // Replaced in place when it expires while the page is open.
  const [oq, setOq] = useState(routeRequest)
  const [state, attempts] = useAttempts()
  // Both are read by the first load, on its clock.
  const { data: loginConfig } = useQuery({ ...loginConfigQuery, enabled: false })
  const { data: app } = useQuery({ ...appBrandQuery(routeRequest ?? ''), enabled: false })
  const fingerprintConfig = loginConfig?.fingerprint ?? null

  const [idx, setIdx] = useState<IdxState | null>(null)
  const [federationProviders, setFederationProviders] = useState<Array<PublicFederationProvider | PublicSamlFederationProvider>>([])
  const [smartCardEnabled, setSmartCardEnabled] = useState(false)
  const [registrationEnabled, setRegistrationEnabled] = useState(false)
  const [redirectNotice, setRedirectNotice] = useState<string | null>(null)
  const [stepUp, setStepUp] = useState<StepUpUi | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const [enrollKind, setEnrollKind] = useState<'totp' | 'otp' | 'hotp' | null>(null)
  const enrollment = useQuery({ ...enrollmentQuery, enabled: enrolling })
  const [values, setValues] = useState<Record<string, string>>({})
  const [identifier, setIdentifier] = useState('')
  // Asked on the first step, sent with the proof. Off on every visit, and kept in this page only.
  const [keepSignedIn, setKeepSignedIn] = useState(false)
  const rememberMe = loginConfig?.login.keepSignedIn === true ? keepSignedIn : undefined

  // Each step shown gets a new number, so the shell can bring it in from the side the person is heading.
  const [screen, setScreen] = useState<{ step: number; direction: Direction }>({ step: 0, direction: 'forward' })
  const messages = useRef<IdxUiMessages | null>(null)
  // What proved the person so far, for the last screen; and what was tried or left in this sign-in, for the list.
  const [proof, setProof] = useState<string[]>([])
  /** Who a passkey or an earlier session turned out to be: no address was typed for those. */
  const [recognized, setRecognized] = useState('')
  const [passedOver, setPassedOver] = useState<ReadonlySet<MethodKind>>(new Set())
  const [passkeyWorked, setPasskeyWorked] = useState(passkeyWorkedHere)
  /** Set once the server has confirmed the whole sign-in: the address it answered with. */
  const [destination, setDestination] = useState<string | null>(null)
  const [appOpen, setAppOpen] = useState(false)
  /** This browser holds a session (it came with one, or signed in here), so starting over must end it. */
  const signedIn = useRef(false)
  /** The person proved who they are on this page, so a request for yet another sign-in is the end of it. */
  const proven = useRef(false)

  const [late, setLate] = useState(false)
  useEffect(() => {
    const timer = setTimeout(() => setLate(true), QUIET_MS)
    return () => clearTimeout(timer)
  }, [])

  /** Show another step. Nothing typed in the last one carries over. */
  function show(update: () => void, direction: Direction = 'forward') {
    setValues({})
    setStepUp(null)
    setEnrolling(false)
    setAppOpen(false)
    update()
    setScreen((current) => ({ step: current.step + 1, direction }))
  }

  const passOver = (method: MethodKind) => setPassedOver((current) => new Set(current).add(method))

  /** Another person, or the same one from the beginning. */
  function forget() {
    proven.current = false
    setIdentifier('')
    setRecognized('')
    setProof([])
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
    const own = /[가-힣]/.test(cause.message) ? cause.message : null
    if (cause.status === 429) throw new Refusal({ text: messages.current?.rate_limited ?? own ?? '', place: 'box', wait: cause.retryAfter })
    throw new Refusal({ text: own ?? fallback ?? '지금은 로그인할 수 없어요. 잠시 후 다시 시도하세요.', place: 'box' })
  }

  /** An idx answer. A 401 means the transaction is over (they last ten minutes): begin a new one. */
  async function idxStep(attempt: Attempt, send: (signal: AbortSignal) => Promise<IdxState>, email = identifier): Promise<Outcome> {
    let next: IdxState
    try {
      next = await attempt.request(send, REPEAT)
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) return startOver(attempt, email)
      return refuse(cause, messages.current?.unavailable)
    }
    await attempt.answered()
    showIdx(next)
  }

  // ── Starting ─────────────────────────────────────────────────────────────────────────────────────

  /** First load: who is asked to sign in, to what, and whether this browser already is. */
  const load: Task = async (attempt) => {
    const began = Date.now()
    const read = async <T,>(send: (signal: AbortSignal) => Promise<T>): Promise<T> => attempt.request(send, REPEAT)
    const [, , first, session, providers, samlProviders, smartCard, registration] = await Promise.all([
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
      fetchFederationProviders(AbortSignal.any([attempt.signal, AbortSignal.timeout(SLOW_AFTER)])).catch(() => []),
      fetchSamlFederationProviders(AbortSignal.any([attempt.signal, AbortSignal.timeout(SLOW_AFTER)])).catch(() => []),
      fetchSmartCardStatus(AbortSignal.any([attempt.signal, AbortSignal.timeout(SLOW_AFTER)])).catch(() => false),
      fetchPublicRegistrationStatus(AbortSignal.any([attempt.signal, AbortSignal.timeout(SLOW_AFTER)])).catch(() => false),
    ]).catch((cause: unknown) => refuse(cause, undefined))
    if (attempt.signal.aborted) throw new Abandoned()
    messages.current = first.ui.messages
    if (!session && Date.now() - began >= QUIET_MS) await attempt.answered()
    setFederationProviders([...providers, ...samlProviders])
    setSmartCardEnabled(smartCard)
    setRegistrationEnabled(registration)
    const stashedError = consumeStashedLoginError()
    const error = search.error ?? stashedError
    setRedirectNotice(!session && error ? loginRedirectErrorMessage(error) : null)
    if (session) {
      // A browser that already holds a session only needs to resume the request.
      signedIn.current = true
      setRecognized(session.user?.email ?? '')
      return attempt.next(finish)
    }
    showIdx(first)
  }

  useEffect(() => {
    attempts.start('load', load)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeRequest, search.error])

  // A page brought back from the browser's memory holds a request that is already used: read it again.
  useEffect(() => {
    const back = (event: PageTransitionEvent) => {
      if (event.persisted) window.location.reload()
    }
    window.addEventListener('pageshow', back)
    return () => window.removeEventListener('pageshow', back)
  }, [])

  /** Back to the first step: after a cancel, or forward once the location has been shared. */
  async function first(attempt: Attempt, direction: Direction = 'back'): Promise<void> {
    const next = await attempt
      .request((signal) => idxIntrospect(oq, { signal }), REPEAT)
      .catch((cause: unknown) => refuse(cause, messages.current?.unavailable))
    await attempt.answered()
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
    await signOut(attempt)
    const request = await attempt.request((signal) => freshSignedRequest(oq ?? '', signal))
    if (!request) {
      window.location.assign(authorizeAddress(oq ?? ''))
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
      if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429) return refuse(cause, undefined)
      if (cause.status !== 403) return startOver(attempt, identifier)
      // The app asks for a second factor this session has not shown yet: offer exactly those.
      const challenge = appChallenge(cause.body)
      if (challenge) {
        await attempt.answered()
        show(() => setStepUp(challenge))
        return
      }
      // Not allowed: say so on the first step, where another account can be used.
      const next = await attempt
        .request((signal) => idxIntrospect(oq, { signal }), REPEAT)
        .catch((failure: unknown) => refuse(failure, messages.current?.unavailable))
      showIdx(next, 'back')
      forget()
      throw new Refusal({ text: next.ui.messages.forbidden_app, place: 'box', code: 'access_denied', trace: cause.trace })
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
    const to = url
    window.location.assign(to)
    return attempt.leaving(() => show(() => setDestination(to)))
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

  // Setting a method up completes the requirement: carry on with the sign-in.
  useEffect(() => {
    if (enrolling && enrollment.data && !enrollment.data.mustEnroll) {
      show(() => setIdx(null))
      attempts.start('load', finish)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enrolling, enrollment.data])

  // ── The steps ────────────────────────────────────────────────────────────────────────────────────

  /** The device's event id, single use: every try needs its own. It has its own limit, so it is not timed. */
  function deviceEvent(attempt: Attempt, action: string, email?: string) {
    return attempt.untimed(() => fingerprintEventId(fingerprintConfig, action, email), fingerprintConfig ? CHECKING_DEVICE : null)
  }

  const passkey: Task = async (attempt) => {
    const failed = messages.current?.passkey_failed
    const eventId = await deviceEvent(attempt, 'login.passkey')
    const optionsJSON = await attempt
      .request((signal) => apiFetch<Parameters<typeof startAuthentication>[0]['optionsJSON']>('/api/auth/passkey/generate-authenticate-options', { signal }))
      .catch((cause: unknown) => refusePasskey(cause))
    // The time in the browser's dialog is the person's.
    const { clientExtensionResults: _, ...response } = await attempt.untimed(() => startAuthentication({ optionsJSON })).catch((cause: unknown) => {
      if (cause instanceof Abandoned) throw cause
      passOver('passkey')
      throw new Refusal({ text: failed ?? '', place: 'box' })
    })
    const verified = await attempt
      .request((signal) =>
        apiFetch<{ user?: { email?: string } } | null>('/api/auth/passkey/verify-authentication', {
          method: 'POST',
          signal,
          body: JSON.stringify({
            response,
            ...(eventId ? { fingerprint: { event_id: eventId } } : {}),
            ...(rememberMe === undefined ? {} : { rememberMe }),
          }),
        }),
      )
      .catch((cause: unknown) => refusePasskey(cause))
    signedIn.current = true
    proven.current = true
    setRecognized(verified?.user?.email ?? '')
    rememberPasskeyWorked()
    setPasskeyWorked(true)
    setProof([idx?.ui.options.find((option) => option.icon === 'passkey')?.label ?? '패스키'])
    return attempt.next(afterSignIn)
  }

  function refusePasskey(cause: unknown): never {
    if (!(cause instanceof ApiError) || cause.status >= 500 || cause.status === 429) return refuse(cause, undefined)
    passOver('passkey')
    const byPlace = (cause.body as { code?: unknown } | null)?.code === 'location_denied' || cause.message.includes('location')
    throw new Refusal(
      byPlace
        ? { text: messages.current?.location_denied ?? '', place: 'box', code: 'location_denied', trace: cause.trace }
        : { text: messages.current?.passkey_failed ?? '', place: 'box' },
    )
  }

  const shareLocation: Task = async (attempt) => {
    const position = await attempt.untimed(currentPosition).catch((cause: unknown) => {
      if (cause instanceof Abandoned) throw cause
      return positionOutcome(cause)
    })
    const outcome = typeof position === 'string' ? position : await attempt.request((signal) => sendPosition(position, signal))
    if (outcome === 'ok') return first(attempt, 'forward')
    const key = { outside: 'location_outside', inaccurate: 'location_inaccurate', blocked: 'location_blocked', rate_limited: 'rate_limited', unavailable: 'unavailable' } as const
    throw new Refusal({ text: messages.current?.[key[outcome]] ?? '', place: 'box' })
  }

  /** The primary button of the step, or Enter in its field. */
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setRedirectNotice(null)
    if (!idx || (missing && !(state.key === 'submit' && (state.stage === 'waiting' || state.stage === 'failed')))) return
    const { stateHandle, ui: { action } } = idx
    attempts.press('submit', () => {
      if (action === 'identify') {
        const email = normalizeIdentifier(values.identifier ?? '')
        setIdentifier(email)
        const identify = async (signal: AbortSignal) => {
          const next = await idxIdentify(stateHandle, email, signal)
          // With one method the server skips the list; the preview needs it for its row.
          return import.meta.env.DEV && appPreview && next.ui.options.length === 0 ? idxChallenge(next.stateHandle, undefined, signal) : next
        }
        attempts.start('submit', async (attempt) => {
          const oidcMatch = await attempt.request((signal) => lookupFederationProvider(email, signal), REPEAT).catch(() => null)
          if (attempt.signal.aborted) throw new Abandoned()
          const matched = oidcMatch ?? await attempt.request((signal) => lookupSamlFederationProvider(email, signal), REPEAT).catch(() => null)
          if (attempt.signal.aborted) throw new Abandoned()
          if (matched) {
            window.location.assign(federationStartAddress(matched.loginUrl, oq))
            return attempt.hold()
          }
          return idxStep(attempt, identify, email)
        })
      } else if (action === 'passkey') {
        attempts.start('submit', passkey)
      } else if (action === 'share-location') {
        attempts.start('submit', shareLocation)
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
          if (!secret) throw new Refusal({ text: TYPE_AGAIN, place: 'note', focus: true })
          const eventId = await attempt.untimed(
            () => fingerprintEventId(fingerprintConfig, 'login.password', identifier),
            fingerprintConfig ? CHECKING_DEVICE : null,
          )
          if (!secret) throw new Refusal({ text: TYPE_AGAIN, place: 'note', focus: true })
          const result = await opaqueSignIn(identifier, secret, {
            send: (request) => attempt.request(request),
            fingerprintEventId: eventId,
            rememberMe,
          })
          if (result.status !== 'ok') {
            passOver('password')
            throw new Refusal({
              text: messages.current?.[result.status] ?? '',
              place: 'box',
              focus: true,
              wait: result.status === 'rate_limited' ? result.retryAfter : null,
              ...('trace' in result ? { code: result.status === 'denied' ? 'access_denied' : 'location_denied', trace: result.trace } : {}),
            })
          }
          signedIn.current = true
          proven.current = true
          setProof(['비밀번호'])
          if (result.stepUp) {
            const challenge = result.stepUp.ui
            await attempt.answered()
            show(() => setStepUp(challenge))
            return
          }
          return attempt.next(afterSignIn)
        }, forget)
      }
    })
  }

  function runAlternative(alternative: Pick<IdxUiAlternative, 'action'>) {
    setRedirectNotice(null)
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
      // An exempt account can sign in from anywhere; the server decides at the end.
      if (action === 'skip-location') return idxStep(attempt, (signal) => idxIntrospect(oq, { skipLocation: true, signal }))
      // Going another way: the list then recommends the next method.
      if (action === 'switch-method') {
        if (idx.ui.badge) passOver(idx.ui.badge)
        return idxStep(attempt, (signal) => idxChallenge(stateHandle, undefined, signal))
      }
      return leave(attempt)
    })
  }

  /** Back to the first step to use another account. */
  const leave: Task = async (attempt) => {
    await signOut(attempt)
    await first(attempt)
    forget()
  }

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
      onPress={() => {
        setRedirectNotice(null)
        attempts.start(control, task)
      }}
    />
  )

  if (destination && (late || screen.step > 1)) {
    const name = app?.name ?? '앱'
    return (
      <SignInShell
        {...shell}
        title="확인했어요"
        // Worded without a particle after the name: which one is right cannot be told for a name in Latin letters.
        description={`${name} 화면이 곧 열려요`}
        status={
          <p role="status" className="text-center text-[13px] text-ink-2">
            {state.stage === 'stuck' ? (
              <span className="auth-say inline-block">
                화면이 넘어가지 않나요?{' '}
                <Button type="button" variant="link" size="sm" className="relative h-auto px-0 text-[13px] text-ink decoration-current! after:absolute after:-inset-2.5" onClick={() => window.location.assign(destination)}>
                  직접 열기
                </Button>
              </span>
            ) : null}
          </p>
        }
      >
        <SignedInList account={recognized || identifier || undefined} proof={proof} last={{ title: `${name} 여는 중`, text: '잠시만 기다려 주세요', spinner: true }} />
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
    const options = (view?.methods ?? []).filter(
      (method) => method.state === 'available' && (method.key === 'totp' || method.key === 'otp' || method.key === 'hotp'),
    )
    return (
      <SignInShell {...shell} title={view?.signIn.title} destination={goingTo} description={view?.signIn.description} account={identifier ? { identifier } : undefined}>
        {view ? (
          <>
            <div className="flex flex-col gap-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-sm font-medium text-ink">{view.signIn.requiredHeading}</h2>
                <p className="text-[13px] text-ink-2 break-keep">{view.signIn.hint}</p>
              </div>
              <ItemGroup className="grid auto-rows-fr gap-2">
                {options.map((method) => (
                  <Item key={method.key} variant="outline">
                    <ItemContent>
                      <ItemTitle>{method.label}</ItemTitle>
                      <ItemDescription className="line-clamp-none">{method.description}</ItemDescription>
                    </ItemContent>
                    <ItemActions>
                      <Button variant="outline" size="sm" disabled={busy} onClick={() => setEnrollKind(method.key as 'totp' | 'otp' | 'hotp')}>
                        {view.signIn.setup}
                      </Button>
                    </ItemActions>
                  </Item>
                ))}
              </ItemGroup>
              {options.length === 0 ? (
                <Alert>
                  <AlertDescription>지금 설정할 수 있는 방법이 없어요. 관리자에게 문의하세요.</AlertDescription>
                </Alert>
              ) : null}
            </div>
            <AuthLinks>
              <AuthLink {...controls} name="leave" label={view.signIn.back} onPress={() => attempts.start('leave', leave)} />
            </AuthLinks>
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
        destination={goingTo}
        description={stepUp.description}
        account={identifier ? { identifier, action: cancel ? change('leave', leave) : undefined } : undefined}
      >
        <TwoFactorForm
          ui={stepUp}
          onVerified={(attempt, method) => {
            setProof((current) => [...current, method])
            return finish(attempt)
          }}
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
  const account = idx.identifier
  // Beside a known account the pill's "변경" is the way back; without one the server's own link stays.
  const cancel = account ? ui.alternatives.find((alternative) => alternative.action === 'cancel') : undefined
  const alternatives = ui.alternatives.filter((alternative) => alternative !== cancel)
  const before = alternatives.filter((alternative) => alternative.placement === 'before')
  const after = alternatives.filter((alternative) => alternative.placement === 'after')
  // The first step says which application is being opened; later steps name themselves and keep it in the line under.
  const later = ui.action !== 'identify'
  const showFederation = !later && federationProviders.length > 0
  const missing = ui.fields.some((field) => field.required && !(values[field.name] ?? '').trim())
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

  const offered = ui.options.map((option) => ({
    ...option,
    kind: option.icon,
    icon: ICONS[option.icon],
    proceed: PROCEED[option.icon],
    onPress: () => attempts.start(methodName(option.id), (attempt) => idxStep(attempt, (signal) => idxChallenge(idx.stateHandle, option.id, signal))),
  }))
  const methods =
    import.meta.env.DEV && appPreview && offered.length > 0
      ? [{ ...APP_METHOD, icon: <BrandMark className="h-auto w-5.5" />, onPress: () => { attempts.abandon(); show(() => setAppOpen(true)) } }, ...offered]
      : offered
  const recommended = recommendedMethod<(typeof offered)[number] | (typeof methods)[number]>(methods, { passkeyWorked, passedOver })
  const links = after.filter((alternative) => alternative.variant === 'link')

  return (
    <SignInShell
      {...shell}
      shortStatus={Boolean(recommended)}
      title={later ? ui.title : signInTitle}
      destination={later && app ? `${app.name}에 로그인하려면` : undefined}
      description={later ? ui.description : organization ? `${organization.name} 계정을 사용하세요` : undefined}
      account={account ? { identifier: account, action: cancel ? change('cancel', leave) : undefined } : undefined}
    >
      {!later && redirectNotice && !state.refusal ? (
        <Alert variant="destructive"><AlertDescription>{redirectNotice}</AlertDescription></Alert>
      ) : null}
      {before.map(button)}
      {showFederation ? federationProviders.map((provider) => {
        const name = `federation-${provider.kind}-${provider.slug}`
        return (
          <ActionButton
            {...controls}
            key={`${provider.kind}-${provider.slug}`}
            name={name}
            label={`${provider.name} 계정으로 계속`}
            type="button"
            variant="outline"
            size="lg"
            className="w-full"
            onPress={() => {
              setRedirectNotice(null)
              attempts.start(name, async (attempt) => {
                window.location.assign(federationStartAddress(provider.loginUrl, oq))
                return attempt.hold()
              })
            }}
          />
        )
      }) : null}
      {!later && smartCardEnabled ? <ActionButton {...controls} name="smart-card" label="스마트카드 · 인증서로 로그인" type="button" variant="outline" size="lg" className="w-full" onPress={() => attempts.start('smart-card', async (attempt) => {
        window.location.assign(`/auth/x509/start?redirect=${encodeURIComponent(authorizeAddress(oq ?? ''))}`)
        return attempt.hold()
      })} /> : null}
      {ui.separator || showFederation || (!later && smartCardEnabled) ? <FieldSeparator>{ui.separator ?? '또는'}</FieldSeparator> : null}

      {recommended ? <MethodList {...controls} methods={methods} recommended={recommended.id} /> : null}

      {ui.submit ? (
        <form onSubmit={submit} noValidate>
          {ui.action === 'opaque-password' ? (
            /* Lets password managers pair the saved credential with this email. */
            <input type="hidden" name="username" autoComplete="username" value={identifier} readOnly />
          ) : null}
          <FieldGroup>
            {ui.fields.map((field) => (
              <ServerField
                key={field.name}
                field={field}
                // One field under the step's own title ("비밀번호 입력") needs no second visible label.
                quietLabel={later && ui.fields.length === 1}
                value={values[field.name] ?? ''}
                describedBy={refusal?.place === 'box' ? ALERT_ID : undefined}
                locked={busy}
                onChange={(value) => {
                  // Other details than the ones on their way: their answer no longer counts.
                  attempts.abandon()
                  setRedirectNotice(null)
                  setValues((current) => ({ ...current, [field.name]: value }))
                }}
              />
            ))}
            {!later && rememberMe !== undefined ? (
              <label data-slot="keep-signed-in" className="flex w-fit cursor-pointer items-center gap-2.5 pl-1.5 text-sm text-ink">
                <Checkbox
                  checked={keepSignedIn}
                  aria-disabled={busy || undefined}
                  aria-describedby="keep-signed-in-hint"
                  onCheckedChange={(checked) => {
                    if (busy) return
                    // A passkey still on its way carries the old choice.
                    if (state.key === 'passkey') attempts.abandon()
                    setRedirectNotice(null)
                    setKeepSignedIn(checked === true)
                  }}
                />
                로그인 상태 유지
                <span id="keep-signed-in-hint" className="sr-only" aria-hidden="true">공용 기기에서는 선택하지 마세요.</span>
              </label>
            ) : null}
            <Field>
              <ActionButton {...controls} name="submit" label={ui.submit.label} type="submit" size="lg" className="w-full" empty={missing} />
            </Field>
          </FieldGroup>
        </form>
      ) : null}

      {after.filter((alternative) => alternative.variant !== 'link').map(button)}
      {links.length > 0 || (!later && registrationEnabled) ? (
        <AuthLinks>
          {!later && registrationEnabled ? <Link to="/register" className="text-[13px] text-ink-2 hover:text-ink">계정 만들기</Link> : null}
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

function ServerField({
  field,
  quietLabel,
  value,
  describedBy,
  locked,
  onChange,
}: {
  field: IdxUiField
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
  const common = {
    id,
    autoComplete: field.autocomplete,
    autoFocus: true,
    required: field.required,
    readOnly: locked,
    'aria-describedby': describedBy,
    value,
    onChange: (event: { target: { value: string } }) => onChange(event.target.value),
  }

  return (
    <Field>
      <FieldLabel htmlFor={id} className={quietLabel ? 'sr-only' : undefined}>
        {field.label}
      </FieldLabel>
      {password ? (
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
        <Input {...common} type="email" inputMode="email" autoCapitalize="off" spellCheck={false} placeholder="name@example.com" />
      )}
    </Field>
  )
}
