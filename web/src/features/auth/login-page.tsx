import { shareLocation } from '@/lib/location'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { ChevronRightIcon, EyeIcon, EyeOffIcon, KeyRoundIcon, RectangleEllipsisIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ComponentProps, type FormEvent, type ReactNode } from 'react'
import { AuthShell, AuthWait, type AuthMotion } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldError, FieldGroup, FieldLabel, FieldSeparator } from '@/components/ui/field'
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
  ItemMedia,
  ItemTitle,
} from '@/components/ui/item'
import { Spinner } from '@/components/ui/spinner'
import { EnrollmentDialogs } from '@/features/security/mfa-section'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { ApiError, apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { fingerprintEventId, loginConfigQuery } from '@/lib/fingerprint'
import {
  idxChallenge,
  idxIdentify,
  idxIntrospect,
  idxRequestLink,
  type IdxIcon,
  type IdxState,
  type IdxUiAlternative,
  type IdxUiField,
} from '@/lib/idx'
import { normalizeIdentifier, opaqueSignIn, type OpaqueSignInResult } from '@/lib/opaque'
import { sessionQuery } from '@/lib/queries'
import type { StepUpUi } from '@/lib/step-up'
import { TwoFactorForm } from './two-factor-form'

const ICONS: Record<IdxIcon, ReactNode> = {
  password: <RectangleEllipsisIcon />,
  passkey: <KeyRoundIcon />,
}

/** The second-factor screen an app's access policy asks for, when the server sent one. */
function appChallenge(body: unknown): StepUpUi | null {
  const ui = (body as { ui?: StepUpUi } | null)?.ui
  return ui && Array.isArray(ui.methods) && ui.methods.length > 0 ? ui : null
}

/** The first step's title; every later step is named by the server. */
const FIRST_TITLE = '로그인'

const CHECKING_DEVICE = '기기를 확인하는 중이에요…'

export function LoginPage() {
  const queryClient = useQueryClient()
  const { oq } = useSearch({ from: '/login' })
  const { data: loginConfig } = useQuery(loginConfigQuery)
  const fingerprintConfig = loginConfig?.fingerprint ?? null
  const { data: existingSession } = useQuery(sessionQuery)

  // The whole screen is `idx.ui`, defined by the server.
  const [idx, setIdx] = useState<IdxState | null>(null)
  const [stepUp, setStepUp] = useState<StepUpUi | null>(null)
  const [values, setValues] = useState<Record<string, string>>({})
  const [identifier, setIdentifier] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [fatal, setFatal] = useState(false)
  const [finishing, setFinishing] = useState(false)
  const continued = useRef(false)
  const [enrolling, setEnrolling] = useState(false)
  const [enrollKind, setEnrollKind] = useState<'totp' | 'otp' | 'hotp' | null>(null)
  const enrollment = useQuery({ ...enrollmentQuery, enabled: enrolling })

  // Each step shown gets a new number, so the shell can bring it in from the side the person is heading.
  const [screen, setScreen] = useState<{ step: number; direction: Exclude<AuthMotion, 'enter'> }>({
    step: 0,
    direction: 'forward',
  })

  /** Show the next step right away (nothing waits for an animation); nothing from the last step carries over. */
  function show(update: () => void, direction: Exclude<AuthMotion, 'enter'> = 'forward') {
    setNotice(null)
    update()
    setScreen((current) => ({ step: current.step + 1, direction }))
  }

  /** Back to the first step: after a cancel, or forward once the location has been shared. */
  async function start(direction: Exclude<AuthMotion, 'enter'> = 'back') {
    const state = await idxIntrospect(oq)
    show(() => {
      setValues({})
      setError(null)
      setIdx(state)
    }, direction)
  }

  useEffect(() => {
    let active = true
    idxIntrospect(oq)
      .then((state) => active && setIdx(state))
      .catch(() => active && setFatal(true))
    return () => {
      active = false
    }
  }, [oq])

  const messages = idx?.ui.messages

  /** Sign-in is complete: resume the signed authorization request (WorkPass code flow). */
  async function finish() {
    // Sign-in success and the session query can both land here; the signed
    // request is single use, so only the first call may continue it.
    if (continued.current) return
    continued.current = true
    setFinishing(true)
    await queryClient.invalidateQueries({ queryKey: ['session'] })
    try {
      const result = await apiFetch<{ redirect?: boolean; url?: string }>(
        '/api/auth/oauth2/continue',
        { method: 'POST', body: JSON.stringify({ postLogin: true, oauth_query: oq }) },
      )
      if (!result.url) throw new Error('missing redirect')
      window.location.assign(result.url)
    } catch (failure) {
      continued.current = false
      setFinishing(false)
      // The app asks for a second factor this session has not shown yet: offer exactly those.
      const challenge = failure instanceof ApiError && failure.status === 403 ? appChallenge(failure.body) : null
      if (challenge) {
        show(() => setStepUp(challenge))
        return
      }
      setStepUp(null)
      await start().catch(() => setFatal(true))
      setError(
        failure instanceof ApiError && failure.status === 403
          ? (messages?.forbidden_app ?? null)
          : (messages?.incomplete ?? null),
      )
    }
  }

  /** A signed-in user whose required second factor is not set up yet gets the setup card first. */
  async function afterSignIn() {
    const view = await queryClient.fetchQuery({ ...enrollmentQuery, staleTime: 0 }).catch(() => null)
    if (view?.mustEnroll) {
      show(() => setEnrolling(true))
      return
    }
    await finish()
  }

  // Setting a method up completes the requirement: carry on with the sign-in.
  useEffect(() => {
    if (enrolling && enrollment.data && !enrollment.data.mustEnroll) {
      setEnrolling(false)
      void finish()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enrolling, enrollment.data])

  // A browser that already holds a session only needs to resume the request.
  useEffect(() => {
    if (existingSession) void finish()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [existingSession])

  async function signInWithPasskey() {
    if (!idx) return
    setError(null)
    setPending(true)
    if (fingerprintConfig) setNotice(CHECKING_DEVICE)
    const eventId = await fingerprintEventId(fingerprintConfig, 'login.passkey')
    setNotice(null)
    const result = await authClient.signIn.passkey(
      undefined,
      eventId
        ? {
            onRequest: (context) => {
              try {
                const body = typeof context.body === 'string' ? JSON.parse(context.body) : {}
                return { ...context, body: JSON.stringify({ ...body, fingerprint: { event_id: eventId } }) }
              } catch {
                return context
              }
            },
          }
        : undefined,
    )
    setPending(false)
    if (result?.error) {
      const refusal = result.error as { code?: unknown; message?: unknown }
      const byPlace = refusal.code === 'location_denied' || String(refusal.message ?? '').includes('location')
      setError(
        result.error.status === 429
          ? idx.ui.messages.rate_limited
          : byPlace
            ? idx.ui.messages.location_denied
            : idx.ui.messages.passkey_failed,
      )
      return
    }
    await afterSignIn()
  }

  async function run<T>(task: () => Promise<T>): Promise<T | undefined> {
    setError(null)
    setPending(true)
    try {
      return await task()
    } catch (failure) {
      setError(
        failure instanceof ApiError && failure.status === 429
          ? (messages?.rate_limited ?? null)
          : (messages?.unavailable ?? null),
      )
      return undefined
    } finally {
      setPending(false)
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!idx) return
    const { action } = idx.ui

    if (action === 'identify') {
      const email = normalizeIdentifier(values.identifier ?? '')
      if (!email) return
      setIdentifier(email)
      const next = await run(async () =>
        idxIdentify(idx.stateHandle, email, oq),
      )
      if (next) {
        show(() => {
          setValues({})
          setIdx(next)
        })
      }
      return
    }

    if (action === 'passkey') {
      await signInWithPasskey()
      return
    }

    if (action === 'share-location') {
      setError(null)
      setPending(true)
      const outcome = await shareLocation()
      setPending(false)
      if (outcome === 'ok') {
        await start('forward').catch(() => setFatal(true))
        return
      }
      const key = { outside: 'location_outside', inaccurate: 'location_inaccurate', blocked: 'location_blocked', rate_limited: 'rate_limited', unavailable: 'unavailable' } as const
      setError(idx.ui.messages[key[outcome]])
      return
    }

    if (action === 'opaque-password') {
      const secret = values.passcode ?? ''
      if (!secret) return
      // The form is emptied before the device agent first loads: it is third-party code in
      // this origin and must not find the password in the page.
      setValues({})
      setError(null)
      setPending(true)
      if (fingerprintConfig) setNotice(CHECKING_DEVICE)
      const eventId = await fingerprintEventId(fingerprintConfig, 'login.password', identifier)
      setNotice(null)
      const result: OpaqueSignInResult = await opaqueSignIn(identifier, secret, eventId)
      setPending(false)
      if (result.status !== 'ok') {
        setError(idx.ui.messages[result.status])
        return
      }
      if (result.stepUp) {
        const challenge = result.stepUp.ui
        show(() => setStepUp(challenge))
        return
      }
      await afterSignIn()
    }
  }

  async function chooseOption(id: string) {
    if (!idx) return
    const next = await run(() => idxChallenge(idx.stateHandle, id))
    if (next) show(() => setIdx(next))
  }

  async function runAlternative(alternative: IdxUiAlternative) {
    if (!idx) return
    if (alternative.action === 'passkey') {
      await signInWithPasskey()
    } else if (alternative.action === 'request-link') {
      setError(null)
      setNotice(null)
      setPending(true)
      try {
        await idxRequestLink(idx.stateHandle)
        setNotice(idx.ui.messages.link_sent)
      } catch (failure) {
        setError(failure instanceof ApiError && failure.status === 429 ? idx.ui.messages.rate_limited : idx.ui.messages.link_unavailable)
      } finally {
        setPending(false)
      }
    } else if (alternative.action === 'skip-location') {
      // An exempt account can sign in from anywhere; the server decides at the end.
      const next = await run(() => idxIntrospect(oq, { skipLocation: true }))
      if (next) show(() => setIdx(next))
    } else if (alternative.action === 'switch-method') {
      const next = await run(() => idxChallenge(idx.stateHandle))
      if (next) show(() => setIdx(next))
    } else {
      setIdentifier('')
      setStepUp(null)
      await start().catch(() => setFatal(true))
    }
  }

  if (fatal) {
    return (
      <AuthShell title={FIRST_TITLE} showApp>
        <Alert variant="destructive">
          <AlertDescription>지금은 로그인할 수 없어요. 잠시 후 다시 시도하세요.</AlertDescription>
        </Alert>
      </AuthShell>
    )
  }
  if (!idx) return <AuthWait />

  if (enrolling) {
    const view: EnrollmentView | undefined = enrollment.data
    const options = (view?.methods ?? []).filter(
      (method) => method.state === 'available' && (method.key === 'totp' || method.key === 'otp' || method.key === 'hotp'),
    )
    return (
      <AuthShell
        steady
        pending={!view || finishing}
        title={view?.signIn.title}
        description={view?.signIn.description}
        account={identifier ? { identifier } : undefined}
        step={screen.step}
        direction={screen.direction}
      >
        {view ? (
          <>
            <div className="flex flex-col gap-3">
              <div className="flex flex-col gap-0.5">
                <h3 className="text-sm font-medium text-ink">{view.signIn.requiredHeading}</h3>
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
                      <Button variant="outline" size="sm" onClick={() => setEnrollKind(method.key as 'totp' | 'otp' | 'hotp')}>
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
              <AuthLink
                onClick={async () => {
                  await authClient.signOut()
                  setEnrolling(false)
                  setIdentifier('')
                  await start().catch(() => setFatal(true))
                }}
              >
                {view.signIn.back}
              </AuthLink>
            </AuthLinks>
            <EnrollmentDialogs view={view} kind={enrollKind} onClose={() => setEnrollKind(null)} />
          </>
        ) : null}
      </AuthShell>
    )
  }

  if (stepUp) {
    const leave = async () => {
      await authClient.signOut()
      await runAlternative({ label: '', action: 'cancel', placement: 'after', variant: 'link' })
    }
    const cancel = stepUp.alternatives.find((alternative) => alternative.action === 'cancel')
    // A passkey sign-in never asked for an address: without the pill, the way back stays a link.
    const links = identifier ? stepUp.alternatives.filter((alternative) => alternative !== cancel) : stepUp.alternatives
    return (
      <AuthShell
        steady
        pending={finishing}
        title={stepUp.title}
        description={stepUp.description}
        account={identifier ? { identifier, onChange: cancel ? () => void leave() : undefined } : undefined}
        step={screen.step}
        direction={screen.direction}
      >
        <TwoFactorForm ui={stepUp} onVerified={finish} />
        {links.length > 0 ? (
          <AuthLinks>
            {links.map((alternative) => (
              <AuthLink key={alternative.action} onClick={leave}>
                {alternative.label}
              </AuthLink>
            ))}
          </AuthLinks>
        ) : null}
      </AuthShell>
    )
  }

  const { ui } = idx
  const account = idx.identifier
  // Beside a known account the pill's "변경" is the way back; without one the server's own link stays.
  const cancel = account ? ui.alternatives.find((alternative) => alternative.action === 'cancel') : undefined
  const alternatives = ui.alternatives.filter((alternative) => alternative !== cancel)
  const before = alternatives.filter((alternative) => alternative.placement === 'before')
  const after = alternatives.filter((alternative) => alternative.placement === 'after')
  const afterButtons = after.filter((alternative) => alternative.variant !== 'link')
  const afterLinks = after.filter((alternative) => alternative.variant === 'link')
  // The first step says which application is being opened; later steps name themselves.
  const titled = ui.action !== 'identify'

  return (
    <AuthShell
      steady
      pending={finishing}
      title={titled ? ui.title : FIRST_TITLE}
      description={titled ? ui.description : undefined}
      showApp={!titled}
      account={
        account
          ? { identifier: account, disabled: pending, onChange: cancel ? () => void runAlternative(cancel) : undefined }
          : undefined
      }
      step={screen.step}
      direction={screen.direction}
    >
      {before.map((alternative) => (
        <AlternativeButton
          key={alternative.action}
          alternative={alternative}
          disabled={pending}
          pending={pending}
          onRun={runAlternative}
        />
      ))}
      {error && !ui.submit ? <FieldError>{error}</FieldError> : null}
      {notice && !error && !ui.submit ? <p className="text-sm text-ink-2" role="status">{notice}</p> : null}
      {ui.separator ? <FieldSeparator>{ui.separator}</FieldSeparator> : null}

      {ui.options.length > 0 ? (
        <ItemGroup className="grid auto-rows-fr gap-2">
          {ui.options.map((option) => (
            <MethodItem
              key={option.id}
              icon={ICONS[option.icon]}
              title={option.label}
              description={option.description}
              disabled={pending}
              onSelect={() => void chooseOption(option.id)}
            />
          ))}
        </ItemGroup>
      ) : null}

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
                // One field under the step's own title ("비밀번호로 확인") needs no second visible label.
                quietLabel={titled && ui.fields.length === 1}
                value={values[field.name] ?? ''}
                invalid={Boolean(error)}
                disabled={pending}
                onChange={(value) => setValues((current) => ({ ...current, [field.name]: value }))}
              />
            ))}
            {error ? <FieldError>{error}</FieldError> : null}
            {notice && !error ? <p className="text-sm text-ink-2" role="status">{notice}</p> : null}
            <Field>
              <Button
                type="submit"
                size="lg"
                className="w-full"
                disabled={
                  pending || ui.fields.some((field) => field.required && !(values[field.name] ?? '').trim())
                }
              >
                {pending ? <Spinner data-icon="inline-start" /> : null}
                {ui.submit.label}
              </Button>
            </Field>
          </FieldGroup>
        </form>
      ) : null}

      {afterButtons.map((alternative) => (
        <AlternativeButton
          key={alternative.action}
          alternative={alternative}
          disabled={pending}
          pending={false}
          onRun={runAlternative}
        />
      ))}
      {afterLinks.length > 0 ? (
        <AuthLinks>
          {afterLinks.map((alternative) => (
            <AuthLink key={alternative.action} disabled={pending} onClick={() => void runAlternative(alternative)}>
              {alternative.label}
            </AuthLink>
          ))}
        </AuthLinks>
      ) : null}
    </AuthShell>
  )
}

/** The quiet ways out of a step, centred under it in one column. */
function AuthLinks({ children }: { children: ReactNode }) {
  return <div className="flex flex-col items-center gap-0.5">{children}</div>
}

function AuthLink({ children, ...props }: Omit<ComponentProps<typeof Button>, 'variant' | 'size'>) {
  return (
    <Button type="button" variant="link" size="sm" className="h-8 text-[13px] text-ink-2 hover:text-ink" {...props}>
      {children}
    </Button>
  )
}

function AlternativeButton({
  alternative,
  disabled,
  pending,
  onRun,
}: {
  alternative: IdxUiAlternative
  disabled: boolean
  pending: boolean
  onRun: (alternative: IdxUiAlternative) => void
}) {
  const link = alternative.variant === 'link'
  return (
    <Button
      variant={alternative.variant}
      size={link ? 'default' : 'lg'}
      className={link ? 'self-start px-0 text-ink-2' : 'w-full'}
      disabled={disabled}
      onClick={() => onRun(alternative)}
    >
      {alternative.icon ? (
        pending ? <Spinner data-icon="inline-start" /> : <span data-icon="inline-start">{ICONS[alternative.icon]}</span>
      ) : null}
      {alternative.label}
    </Button>
  )
}

function ServerField({
  field,
  quietLabel,
  value,
  invalid,
  disabled,
  onChange,
}: {
  field: IdxUiField
  quietLabel: boolean
  value: string
  invalid: boolean
  disabled: boolean
  onChange: (value: string) => void
}) {
  const [visible, setVisible] = useState(false)
  const id = `field-${field.name}`

  if (field.kind === 'password') {
    return (
      <Field data-invalid={invalid ? true : undefined}>
        <FieldLabel htmlFor={id} className={quietLabel ? 'sr-only' : undefined}>
          {field.label}
        </FieldLabel>
        <InputGroup>
          <InputGroupInput
            id={id}
            type={visible ? 'text' : 'password'}
            autoComplete={field.autocomplete}
            autoFocus
            placeholder={quietLabel ? field.label : undefined}
            required={field.required}
            aria-invalid={invalid ? true : undefined}
            value={value}
            disabled={disabled}
            onChange={(event) => onChange(event.target.value)}
          />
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
      </Field>
    )
  }

  return (
    <Field data-invalid={invalid ? true : undefined}>
      <FieldLabel htmlFor={id} className={quietLabel ? 'sr-only' : undefined}>
          {field.label}
        </FieldLabel>
      <Input
        id={id}
        type="email"
        aria-invalid={invalid ? true : undefined}
        inputMode="email"
        autoComplete={field.autocomplete}
        autoCapitalize="off"
        spellCheck={false}
        placeholder="name@example.com"
        autoFocus
        required={field.required}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      />
    </Field>
  )
}

function MethodItem({
  icon,
  title,
  description,
  disabled,
  onSelect,
}: {
  icon: ReactNode
  title: string
  description?: string
  disabled?: boolean
  onSelect: () => void
}) {
  return (
    <Item variant="outline" asChild>
      <button type="button" className="group/method min-h-[66px] flex-nowrap text-left" disabled={disabled} onClick={onSelect}>
        <ItemMedia variant="icon" className="translate-y-0! self-center! text-ink">{icon}</ItemMedia>
        <ItemContent className="gap-0">
          <ItemTitle className="text-md">{title}</ItemTitle>
          {description ? <ItemDescription>{description}</ItemDescription> : null}
        </ItemContent>
        <ItemActions>
          <ChevronRightIcon className="text-ink-3 transition-[color,translate] duration-(--dur-fast) ease-noon group-hover/method:translate-x-0.5 group-hover/method:text-ink" />
        </ItemActions>
      </button>
    </Item>
  )
}
