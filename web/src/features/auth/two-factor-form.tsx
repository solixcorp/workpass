import { startAuthentication } from '@simplewebauthn/browser'
import { BellRingIcon, CircleHelpIcon, KeyRoundIcon, LifeBuoyIcon, MailIcon, MessageSquareIcon, MicrochipIcon, SmartphoneIcon, TabletSmartphoneIcon } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { Button } from '@/components/ui/button'
import { ApiError, apiFetch } from '@/lib/api'
import { Abandoned, isBusy, Refusal, type Attempt, type Attempts, type AttemptState, type Task } from '@/lib/attempt'
import { recommendedSecond, rememberSecondWorked, secondWorkedHere } from '@/lib/recommend'
import type { StepUpMethodUi, StepUpUi } from '@/lib/step-up'
import { useAttempts } from '@/lib/use-attempts'
import { ActionButton, ALERT_ID, AttemptStatus, MethodRows, methodName } from './attempt-controls'
import { PushApproval } from './push-approval'
import { useWithPush } from './use-with-push'

/** The person closed the browser's passkey prompt, or it timed out. The library wraps the browser's error. */
function isPasskeyDeclined(cause: unknown): boolean {
  if (!(cause instanceof Error)) return false
  const code = (cause as { code?: unknown }).code
  const original = (cause as { cause?: unknown }).cause
  return (
    cause.name === 'NotAllowedError' ||
    code === 'ERROR_CEREMONY_ABORTED' ||
    (original instanceof Error && original.name === 'NotAllowedError')
  )
}

type Key = StepUpMethodUi['key']

const CODE_PATHS: Partial<Record<Key, string>> = {
  totp: '/api/auth/two-factor/verify-totp',
  sms: '/api/auth/two-factor/verify-otp',
  email: '/api/auth/two-factor/verify-otp',
  backup_code: '/api/auth/two-factor/verify-backup-code',
  hotp: '/api/mfa/hotp/verify',
}

/** A right code that was already used: an app that asks every time wants one nobody has used yet. */
const USED_CODE: Partial<Record<Key, string>> = {
  totp: '이미 쓴 코드예요. 인증 앱에 다음 코드가 나오면 그 코드를 입력하세요.',
  hotp: '이미 쓴 코드예요. 토큰 버튼을 다시 눌러 새 코드를 입력하세요.',
  sms: '이미 쓴 코드예요. 새 코드를 받아 입력하세요.',
  email: '이미 쓴 코드예요. 새 코드를 받아 입력하세요.',
}

const ICON: Record<Key, ReactNode> = {
  passkey: <KeyRoundIcon />,
  totp: <SmartphoneIcon />,
  sms: <MessageSquareIcon />,
  email: <MailIcon />,
  workpass_push: <TabletSmartphoneIcon />,
  duo_push: <BellRingIcon />,
  hotp: <MicrochipIcon />,
  backup_code: <LifeBuoyIcon />,
}

const HELP = '도움이 더 필요하신가요?'

const post = <T,>(attempt: Attempt, path: string, body: unknown = {}, headers?: HeadersInit) =>
  attempt.request((signal) => apiFetch<T>(path, { method: 'POST', body: JSON.stringify(body), signal, headers }))

/**
 * Second factor: the recommended method and the others under it, then the one that was chosen. Every
 * label, hint and message comes from `ui`, the definition the server sent. For a code by text message or
 * email the person first types where it goes; the server compares that before anything is sent.
 *
 * `shared`: the sign-in card passes its own attempts and shows their status itself.
 * `alreadyDone`: asked before a retry. A code works once, so when the answer to a right one was lost,
 * sending it again would be refused; the server is asked first whether it already counted.
 */
export function TwoFactorForm({ ui: sent, ...props }: Props) {
  const ui = useWithPush(sent)
  return <MethodForm {...props} ui={ui} />
}

type Props = {
  ui: StepUpUi
  /** Runs under the same button. */
  onVerified: (attempt: Attempt) => ReturnType<Task> | void
  onCancel?: () => void
  shared?: [AttemptState, Attempts]
  alreadyDone?: (signal: AbortSignal) => Promise<boolean>
  appOpening?: string
  /** Under the main button, at the list and at every method, so that it moves nothing. */
  choice?: ReactNode
}

function MethodForm({ ui, onVerified, onCancel, shared, alreadyDone, choice, appOpening }: Props) {
  const own = useAttempts()
  const openingHeaders = appOpening ? { 'X-WorkPass-App-Opening': appOpening } : undefined
  const [state, attempts] = shared ?? own
  const usable = ui.methods.filter((entry) => entry.unavailable === undefined)
  const only = ui.methods.length === 1 ? usable.find((entry) => entry.input === 'text' || entry.input === 'otp6') : undefined
  const [chosen, setChosen] = useState<Key | null>(null)
  const method = only ?? usable.find((entry) => entry.key === chosen) ?? null
  const [help, setHelp] = useState(false)
  const helpTitle = useRef<HTMLHeadingElement>(null)
  const helpLink = useRef<HTMLButtonElement>(null)
  const returnToHelp = useRef(false)
  const [worked] = useState(secondWorkedHere)
  const [passedOver, setPassedOver] = useState<ReadonlySet<Key>>(new Set())
  const [code, setCode] = useState('')
  const [destination, setDestination] = useState('')
  /** `maybe`: the person went on before the server had answered. */
  const [sent, setSent] = useState<'yes' | 'maybe' | null>(null)
  const busy = isBusy(state)
  const wrong = state.refusal?.place === 'field' ? state.refusal : null

  // What was refused is gone from the field; the cursor goes back there.
  useEffect(() => {
    if (wrong) document.getElementById('two-factor-field')?.focus()
  }, [wrong])

  // Back on the list the pressed link is gone; a keyboard goes on from the first method.
  const list = useRef<HTMLDivElement>(null)
  const left = useRef(false)
  useEffect(() => {
    if (!chosen && left.current) list.current?.querySelector<HTMLButtonElement>('button:enabled:not([aria-disabled="true"])')?.focus()
    left.current = Boolean(chosen)
  }, [chosen])

  useEffect(() => {
    if (help) helpTitle.current?.focus()
    else if (returnToHelp.current) {
      const trigger = helpLink.current ?? list.current?.querySelector<HTMLButtonElement>('[data-control="method:help"]')
      trigger?.focus()
      returnToHelp.current = false
    }
  }, [help])

  const passOver = (key: Key) => setPassedOver((current) => new Set(current).add(key))

  function choose(next: Key | null) {
    attempts.abandon()
    if (method && !next) passOver(method.key)
    setChosen(next)
    setSent(null)
    setCode('')
    setDestination('')
  }

  /** What a refusal means here. A failed request is not one, and goes on to the clock. */
  function refuse(cause: unknown, place: 'box' | 'field', message: string): never {
    if (!(cause instanceof ApiError) || cause.status >= 500) throw cause
    if (cause.status === 429) throw new Refusal({ text: cause.codeLocked ? cause.message : ui.messages.rate_limited, place: 'box', wait: cause.retryAfter })
    throw new Refusal({ text: message, place })
  }

  /** Runs one verification, then hands over to whatever follows it, under the same button. */
  function verify(name: string, used: StepUpMethodUi, work: (attempt: Attempt) => Promise<void>) {
    attempts.start(name, async (attempt) => {
      const done = attempt.retried && alreadyDone ? await attempt.request(alreadyDone) : false
      if (!done) await work(attempt)
      rememberSecondWorked(used.key)
      return attempt.next(async (next) => onVerified(next))
    })
  }

  function sendPush(push: StepUpMethodUi) {
    verify(methodName(push.key), push, async (attempt) => {
      // The answer comes when the person has approved on the phone, so its time says nothing about the server.
      const { result } = await attempt
        .untimed(() => apiFetch<{ result: string }>('/api/mfa/duo/verify', { method: 'POST', body: '{}', signal: attempt.signal, headers: openingHeaders }), push.send?.hint)
        .catch((cause) => refuse(cause, 'box', ui.messages.invalid_code))
      if (result === 'allow') return
      passOver(push.key)
      throw new Refusal({ text: ui.messages.push_denied, place: 'box' })
    })
  }

  /** The browser asks for the passkey; only the signed assertion goes to the server. */
  function checkPasskey(passkey: StepUpMethodUi) {
    verify(methodName(passkey.key), passkey, async (attempt) => {
      const failed = '패스키를 확인하지 못했어요.'
      const said = (cause: unknown) => (cause instanceof ApiError && cause.status === 409 && /[가-힣]/.test(cause.message) ? cause.message : failed)
      const optionsJSON = await post<Parameters<typeof startAuthentication>[0]['optionsJSON']>(attempt, '/api/security/step-up/passkey/options', {}, openingHeaders).catch(
        (cause) => refuse(cause, 'box', said(cause)),
      )
      const assertion = await attempt.untimed(() => startAuthentication({ optionsJSON })).catch((cause: unknown) => {
        if (cause instanceof Abandoned) throw cause
        passOver(passkey.key)
        throw new Refusal({ text: isPasskeyDeclined(cause) ? '패스키 확인이 취소됐거나 시간이 지났어요. 다시 시도하세요.' : failed, place: 'box' })
      })
      await post(attempt, '/api/security/step-up/passkey/verify', assertion, openingHeaders).catch((cause) => refuse(cause, 'box', said(cause)))
    })
  }

  const status = shared ? null : <AttemptStatus state={state} />
  const cancel = onCancel ? (
    <Button type="button" variant="ghost" size="lg" className="w-full text-ink-2" onClick={onCancel} disabled={busy}>
      {ui.alternatives[0]?.label}
    </Button>
  ) : null

  if (help) {
    return (
      <section data-slot="step-up-help" className="flex flex-col gap-3 break-keep">
        <h2 ref={helpTitle} tabIndex={-1} className="text-center text-lg font-semibold outline-none">관리자에게 도움을 받으세요</h2>
        <p className="text-sm leading-relaxed text-pretty text-ink-2">
          휴대폰을 바꿨거나 인증 방법을 쓸 수 없으면 회사의 WorkPass 관리자에게 로그인을 위한 도움을 요청하세요.
          관리자가 본인인지 확인한 뒤 인증 방법을 초기화해 줄 수 있어요.
        </p>
        <p className="text-[13px] font-medium">관리자는 비밀번호나 인증 코드를 묻지 않아요.</p>
        <Button type="button" variant="outline" size="lg" onClick={() => {
          returnToHelp.current = true
          setHelp(false)
        }}>
          뒤로
        </Button>
      </section>
    )
  }

  if (!method) {
    const recommended = recommendedSecond(usable.map((entry) => entry.key), { worked, passedOver })
    const first = usable.find((entry) => entry.key === recommended)
    const ordered = first ? [first, ...ui.methods.filter((entry) => entry !== first)] : ui.methods
    return (
      <>
        {ui.methods.length === 0 ? (
          <Alert>
            <AlertDescription>지금 쓸 수 있는 인증 방법이 없어요.</AlertDescription>
          </Alert>
        ) : null}
        <div ref={list}>
          <MethodRows
            state={state}
            attempts={attempts}
            methods={[
              ...ordered.map((entry) => ({
                id: entry.key,
                icon: ICON[entry.key],
                label: entry.label,
                description: entry.description,
                unavailable: entry.unavailable,
                onPress: () => (entry.input === 'passkey' ? checkPasskey(entry) : entry.input === 'push' ? sendPush(entry) : choose(entry.key)),
              })),
              { id: 'help', icon: <CircleHelpIcon />, label: HELP, description: '회사 관리자에게 로그인 도움을 요청해요.', onPress: () => setHelp(true) },
            ]}
          />
        </div>
        {usable.length > 0 ? choice : null}
        {status}
        {cancel}
      </>
    )
  }

  const another = only ? null : (
    <Button type="button" variant="link" size="lg" className="text-[13px] text-ink-2 hover:text-ink" disabled={busy} onClick={() => choose(null)}>
      다른 방법으로 확인
    </Button>
  )

  if (method.input === 'number') {
    const name = `second-factor:${method.key}`
    return (
      <FieldGroup>
        <PushApproval
          state={state}
          attempts={attempts}
          name={name}
          method={method}
          appOpening={appOpening}
          refuse={(cause, message) => {
            passOver(method.key)
            return refuse(cause, 'box', message)
          }}
          // The server has recorded the proof by now, so only what follows it is left to do.
          onApproved={() => verify(name, method, async () => undefined)}
        />
        {choice}
        {another ? <div className="flex flex-col items-center">{another}</div> : null}
        {status}
        {cancel}
      </FieldGroup>
    )
  }

  const confirm = method.send?.confirm
  const asking = Boolean(method.send) && !sent
  const digits = asking ? (confirm?.kind === 'last4' ? 4 : 0) : method.input === 'otp6' ? 6 : 0
  const value = asking ? destination : code
  const ready = digits ? value.length === digits : Boolean(value.trim())
  const name = `second-factor:${method.key}${asking ? ':send' : ''}`

  function sendCode({ key }: StepUpMethodUi) {
    // Slow, not failed: the first code is most likely on its way. Asking again would send a second one that
    // makes the first useless, so go on to the field, where a new code can be asked for on purpose.
    const underway = state.key === name && state.stage === 'waiting'
    attempts.start(name, async (attempt) => {
      if (!underway) {
        // Without the signal: leaving this attempt must not cut the delivery off.
        await attempt
          .request(() => apiFetch('/api/auth/two-factor/send-otp', { method: 'POST', body: JSON.stringify({ channel: key, confirm: destination.trim() }) }))
          .catch((cause) => {
            const about = cause instanceof ApiError ? (cause.body as { code?: unknown } | null)?.code : null
            const mismatch = about === 'destination_mismatch'
            if (mismatch) setDestination('')
            if (about === 'delivery_unavailable') passOver(key)
            return refuse(cause, mismatch ? 'field' : 'box', cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '코드를 보내지 못했어요.')
          })
      }
      await attempt.answered()
      setSent(underway ? 'maybe' : 'yes')
    })
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!method) return
    // Enter in the field: the same as the button, so nothing to send means nothing happens.
    const again = state.key === name && (state.stage === 'waiting' || state.stage === 'failed')
    if (!again && !ready) return
    // Pressed again while the answer is late, a send does not repeat itself (see sendCode).
    if (asking && again && state.stage === 'waiting') return sendCode(method)
    attempts.press(name, () => {
      if (asking) return sendCode(method)
      const typed = code.trim()
      verify(name, method, async (attempt) => {
        await post(attempt, CODE_PATHS[method.key]!, { code: typed }, openingHeaders).catch((cause) => {
          if (cause instanceof ApiError && cause.status < 500) setCode('')
          // Right, but not for this opening: a code opens one app, so a second app wants the next one.
          // An authenticator code counts once anywhere, so a second sign-in within its time wants the next one too.
          const used = cause instanceof ApiError && cause.status === 409 && (Boolean(appOpening) || (cause.body as { code?: unknown } | null)?.code === 'code_used')
          // The server takes these codes only from an account that has them set up, whatever it offered.
          if (cause instanceof ApiError && cause.status === 403) return refuse(cause, 'box', '이 계정에는 이 인증 방법이 아직 등록되지 않았어요. 보안에서 2차 인증을 등록한 뒤 다시 시도하세요.')
          return refuse(cause, 'field', used ? (USED_CODE[method.key] ?? '이미 쓴 코드예요. 쓰지 않은 코드를 입력하세요.') : ui.messages.invalid_code)
        })
      })
    })
  }

  /** Something else is typed: whatever is still on its way no longer counts. */
  function change(next: string) {
    if (busy) return
    attempts.abandon()
    if (asking) setDestination(next)
    else setCode(next)
  }

  const hint = asking ? method.send?.hint : sent === 'maybe' ? '코드가 오면 입력하세요. 오지 않으면 다시 받으세요.' : (method.send?.sent ?? method.description)
  const field = {
    id: 'two-factor-field',
    autoFocus: true,
    readOnly: busy,
    'aria-invalid': wrong ? true : undefined,
    'aria-describedby': wrong ? 'two-factor-error' : state.refusal ? ALERT_ID : 'two-factor-hint',
  }

  return (
    <form key={name} onSubmit={submit} noValidate data-confirm={asking ? confirm?.kind : undefined}>
      <FieldGroup>
        <Field data-invalid={wrong ? true : undefined}>
          <FieldLabel htmlFor={field.id}>{asking ? confirm?.label : method.fieldLabel}</FieldLabel>
          {digits ? (
            <InputOTP {...field} maxLength={digits} value={value} onChange={change} autoComplete={asking ? 'off' : 'one-time-code'} inputMode="numeric" pattern="^[0-9]*$">
              <InputOTPGroup>
                {Array.from({ length: digits }, (_, index) => (
                  <InputOTPSlot key={index} index={index} aria-invalid={wrong ? true : undefined} />
                ))}
              </InputOTPGroup>
            </InputOTP>
          ) : (
            <Input
              {...field}
              {...(asking ? { type: 'email', inputMode: 'email' as const, placeholder: 'name@example.com' } : {})}
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              value={value}
              onChange={(event) => change(event.target.value)}
            />
          )}
          {wrong ? <FieldError id="two-factor-error">{wrong.text}</FieldError> : hint ? <FieldDescription id="two-factor-hint">{hint}</FieldDescription> : null}
        </Field>
        <Field>
          <ActionButton state={state} attempts={attempts} name={name} label={asking ? method.send!.label : ui.submit.label} type="submit" size="lg" className="w-full" empty={!ready} />
        </Field>
        {choice}
        <div className="flex flex-col items-center gap-0.5">
          {sent ? (
            <Button
              type="button"
              variant="link"
              size="lg"
              className="text-[13px] text-ink-2 hover:text-ink"
              disabled={busy}
              onClick={() => {
                // What was typed stays: one more press sends the next code.
                attempts.abandon()
                setSent(null)
                setCode('')
              }}
            >
              코드 다시 받기
            </Button>
          ) : null}
          {another}
          {only ? (
            <Button ref={helpLink} type="button" variant="link" size="lg" className="text-[13px]" disabled={busy} onClick={() => setHelp(true)}>
              {HELP}
            </Button>
          ) : null}
        </div>
        {status}
        {cancel}
      </FieldGroup>
    </form>
  )
}
