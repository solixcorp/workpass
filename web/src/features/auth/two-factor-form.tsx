import { startAuthentication } from '@simplewebauthn/browser'
import { useEffect, useState, type FormEvent } from 'react'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { Button } from '@/components/ui/button'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ApiError, apiFetch } from '@/lib/api'
import { Abandoned, isBusy, Refusal, type Attempt, type Attempts, type AttemptState, type Task } from '@/lib/attempt'
import type { StepUpMethodUi, StepUpUi } from '@/lib/step-up'
import { useAttempts } from '@/lib/use-attempts'
import { ActionButton, ALERT_ID, AttemptStatus } from './attempt-controls'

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

const CODE_PATHS: Partial<Record<StepUpMethodUi['key'], string>> = {
  totp: '/api/auth/two-factor/verify-totp',
  otp: '/api/auth/two-factor/verify-otp',
  backup_code: '/api/auth/two-factor/verify-backup-code',
  hotp: '/api/mfa/hotp/verify',
}

const post = <T,>(attempt: Attempt, path: string, body: unknown = {}) =>
  attempt.request((signal) => apiFetch<T>(path, { method: 'POST', body: JSON.stringify(body), signal }))

/**
 * Second-factor form. Every label, hint and message comes from `ui`, the
 * definition the server sent; this component only runs the verification.
 *
 * `shared`: the sign-in card passes its own attempts and shows their status itself.
 * `alreadyDone`: asked before a retry. A code works once, so when the answer to a right one was lost,
 * sending it again would be refused; the server is asked first whether it already counted.
 */
export function TwoFactorForm({
  ui,
  onVerified,
  onCancel,
  shared,
  alreadyDone,
}: {
  ui: StepUpUi
  /** Runs under the same button, with the name of the method that was used. */
  onVerified: (attempt: Attempt, method: string) => ReturnType<Task> | void
  onCancel?: () => void
  shared?: [AttemptState, Attempts]
  alreadyDone?: (signal: AbortSignal) => Promise<boolean>
}) {
  const own = useAttempts()
  const [state, attempts] = shared ?? own
  const [methodKey, setMethodKey] = useState(ui.methods[0]?.key ?? 'backup_code')
  const method = ui.methods.find((entry) => entry.key === methodKey) ?? ui.methods[0]!
  const [code, setCode] = useState('')
  const [otpSent, setOtpSent] = useState(false)
  const busy = isBusy(state)
  const name = `second-factor:${method.key}`
  const sendName = `${name}:send`
  const wrong = state.refusal?.place === 'field' ? state.refusal : null

  // A refused code is gone from the field; the cursor goes back there.
  useEffect(() => {
    if (wrong) document.getElementById('two-factor-code')?.focus()
  }, [wrong])

  /** What a refusal means here. A failed request is not one, and goes on to the clock. */
  function refuse(cause: unknown, place: 'box' | 'field', message: string): never {
    if (!(cause instanceof ApiError) || cause.status >= 500) throw cause
    if (cause.status === 429) throw new Refusal({ text: ui.messages.rate_limited, place: 'box', wait: cause.retryAfter })
    throw new Refusal({ text: message, place })
  }

  /** Runs one verification, then hands over to whatever follows it, under the same button. */
  function verify(work: (attempt: Attempt) => Promise<void>) {
    attempts.start(name, async (attempt) => {
      const done = attempt.retried && alreadyDone ? await attempt.request(alreadyDone) : false
      if (!done) await work(attempt)
      return attempt.next(async (next) => onVerified(next, method.label))
    })
  }

  function sendOtp() {
    // Slow, not failed: the first code is most likely on its way. Asking again would send a second one that
    // makes the first useless, so go on to the field, where a new code can be asked for on purpose.
    const underway = state.key === sendName && state.stage === 'waiting'
    attempts.start(sendName, async (attempt) => {
      // Without the signal: leaving this attempt must not cut the delivery off.
      if (!underway) {
        await attempt
          .request(() => apiFetch('/api/auth/two-factor/send-otp', { method: 'POST', body: '{}' }))
          .catch((cause) => refuse(cause, 'box', ui.messages.invalid_code))
      }
      await attempt.answered()
      setOtpSent(true)
    })
  }

  function sendPush() {
    verify(async (attempt) => {
      // The answer comes when the person has approved on the phone, so its time says nothing about the server.
      const { result } = await attempt
        .untimed(() => apiFetch<{ result: string }>('/api/mfa/duo/verify', { method: 'POST', body: '{}', signal: attempt.signal }))
        .catch((cause) => refuse(cause, 'box', ui.messages.invalid_code))
      if (result !== 'allow') throw new Refusal({ text: ui.messages.push_denied, place: 'box' })
    })
  }

  /** The browser asks for the passkey; only the signed assertion goes to the server. */
  function checkPasskey() {
    verify(async (attempt) => {
      const failed = '패스키를 확인하지 못했어요.'
      const said = (cause: unknown) => (cause instanceof ApiError && cause.status === 409 && /[가-힣]/.test(cause.message) ? cause.message : failed)
      const optionsJSON = await post<Parameters<typeof startAuthentication>[0]['optionsJSON']>(attempt, '/api/security/step-up/passkey/options').catch(
        (cause) => refuse(cause, 'box', said(cause)),
      )
      const assertion = await attempt.untimed(() => startAuthentication({ optionsJSON })).catch((cause: unknown) => {
        if (cause instanceof Abandoned) throw cause
        throw new Refusal({ text: isPasskeyDeclined(cause) ? '패스키 확인이 취소됐거나 시간이 지났어요. 다시 시도하세요.' : failed, place: 'box' })
      })
      await post(attempt, '/api/security/step-up/passkey/verify', assertion).catch((cause) => refuse(cause, 'box', said(cause)))
    })
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // Enter in the field: the same as the button, so nothing to send means nothing happens.
    const again = state.key === name && (state.stage === 'waiting' || state.stage === 'failed')
    if (method.input === 'passkey' || method.input === 'push' || needsSend || (!again && !ready)) return
    attempts.press(name, () => {
      const typed = code.trim()
      verify(async (attempt) => {
        await post(attempt, CODE_PATHS[method.key]!, { code: typed }).catch((cause) => {
          if (cause instanceof ApiError && cause.status < 500) setCode('')
          return refuse(cause, 'field', ui.messages.invalid_code)
        })
      })
    })
  }

  /** Another code or another method: whatever is still on its way no longer counts. */
  function change(value: string) {
    if (busy) return
    attempts.abandon()
    setCode(value)
  }

  const needsSend = Boolean(method.send) && !otpSent && method.input !== 'push'
  const ready = method.input === 'otp6' ? code.length === 6 : Boolean(code.trim())
  const direct =
    method.input === 'passkey'
      ? { name, hint: method.send?.hint ?? method.description ?? '', label: method.send?.label ?? method.label, press: checkPasskey }
      : method.input === 'push' && method.send
        ? { name, ...method.send, press: sendPush }
        : needsSend && method.send
          ? { name: sendName, ...method.send, press: sendOtp }
          : null
  const field = {
    id: 'two-factor-code',
    autoFocus: true,
    readOnly: busy,
    'aria-invalid': wrong ? true : undefined,
    'aria-describedby': wrong ? 'two-factor-error' : state.refusal ? ALERT_ID : undefined,
  }

  return (
    <form onSubmit={submit} noValidate>
      <FieldGroup>
        {ui.methods.length > 1 ? (
          <Tabs
            value={method.key}
            onValueChange={(value) => {
              if (busy) return
              attempts.abandon()
              setMethodKey(value as typeof methodKey)
              setOtpSent(false)
              setCode('')
            }}
          >
            <TabsList full>
              {ui.methods.map((item) => (
                <TabsTrigger key={item.key} value={item.key} aria-disabled={busy || undefined}>
                  {item.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        ) : null}
        {direct ? (
          <Field>
            <FieldDescription>{direct.hint}</FieldDescription>
            <ActionButton
              key={direct.name}
              state={state}
              attempts={attempts}
              name={direct.name}
              label={direct.label}
              type="button"
              size="lg"
              className="w-full"
              onPress={direct.press}
            />
          </Field>
        ) : (
          <>
            <Field data-invalid={wrong ? true : undefined}>
              <FieldLabel htmlFor="two-factor-code">{method.fieldLabel}</FieldLabel>
              {method.input === 'otp6' ? (
                <InputOTP {...field} maxLength={6} value={code} onChange={change} autoComplete="one-time-code" inputMode="numeric" pattern="^[0-9]*$">
                  <InputOTPGroup>
                    {Array.from({ length: 6 }, (_, index) => (
                      <InputOTPSlot key={index} index={index} aria-invalid={wrong ? true : undefined} />
                    ))}
                  </InputOTPGroup>
                </InputOTP>
              ) : (
                <Input {...field} autoComplete="off" autoCapitalize="off" value={code} onChange={(event) => change(event.target.value)} />
              )}
              {wrong ? <FieldError id="two-factor-error">{wrong.text}</FieldError> : null}
            </Field>
            <Field>
              <ActionButton state={state} attempts={attempts} name={name} label={ui.submit.label} type="submit" size="lg" className="w-full" empty={!ready} />
              {method.send && method.input !== 'push' ? (
                <Button
                  type="button"
                  variant="ghost"
                  className="w-full"
                  disabled={busy}
                  onClick={() => {
                    attempts.abandon()
                    setOtpSent(false)
                    setCode('')
                  }}
                >
                  코드 다시 받기
                </Button>
              ) : null}
            </Field>
          </>
        )}
        {shared ? null : <AttemptStatus state={state} />}
        {onCancel ? (
          <Field>
            <Button type="button" variant="ghost" className="w-full" onClick={onCancel} disabled={busy}>
              {ui.alternatives[0]?.label}
            </Button>
          </Field>
        ) : null}
      </FieldGroup>
    </form>
  )
}
