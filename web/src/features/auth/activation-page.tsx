import { useQuery } from '@tanstack/react-query'
import { CheckCircle2Icon, CheckIcon, CircleIcon, EyeIcon, EyeOffIcon, UserIcon } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { BrandMark } from '@/components/brand-mark'
import { LoadingScreen } from '@/components/loading-screen'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group'
import { Separator } from '@/components/ui/separator'
import { Spinner } from '@/components/ui/spinner'
import {
  ACTIVATION_REFUSAL,
  activateAccount,
  checkActivationPassword,
  inspectActivation,
  passwordRequirementChecks,
  type ActivationUi,
} from '@/lib/activation'

// The token travels in the URL fragment so it never reaches server logs or Referer.
function readToken(): string {
  return window.location.hash.replace(/^#/, '')
}

export function ActivationPage() {
  const [token] = useState(readToken)
  // Held in state from here on: the link leaves the address bar and history
  // at once, so a shared screen, a bookmark or a later visitor cannot reuse it.
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname + window.location.search)
  }, [])
  const { data, isPending, error } = useQuery({
    queryKey: ['activation', token],
    queryFn: () => inspectActivation(token),
    enabled: token.length > 0,
    retry: false,
    staleTime: Infinity,
  })

  if (token.length > 0 && isPending) return <LoadingScreen />
  if (!data || error) {
    return (
      <Shell>
        <Alert variant="destructive">
          <AlertDescription>
            링크가 올바르지 않거나 만료됐어요. 관리자에게 새 링크를 요청하세요.
          </AlertDescription>
        </Alert>
      </Shell>
    )
  }
  return <ActivationForm token={token} email={data.email} ui={data.ui} />
}

function ActivationForm({ token, email, ui }: { token: string; email: string; ui: ActivationUi }) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [visible, setVisible] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)
    if (password !== confirm) return setError(ui.messages.mismatch)
    setPending(true)
    const problem = await checkActivationPassword(token, password, ui)
    if (problem) {
      setPending(false)
      return setError(problem)
    }
    const secret = password
    setPassword('')
    setConfirm('')
    const result = await activateAccount(token, secret, ui.rules)
    setPending(false)
    if (result === 'ok') {
      setDone(true)
      return
    }
    setError(
      result === 'invalid_link'
        ? ui.messages.invalid_link
        : result === 'rate_limited'
          ? ui.messages.rate_limited
          : result === 'breached' || result === 'weak'
            ? ACTIVATION_REFUSAL[result]
            : ui.messages.unavailable,
    )
  }

  if (done) {
    return (
      <Shell>
        <div className="flex flex-col items-center gap-3 text-center">
          <CheckCircle2Icon className="size-[22px] text-ok-text" />
          <h1 className="text-xl font-semibold tracking-[-0.01em]">{ui.done.title}</h1>
          <p className="text-sm text-ink-2">{ui.done.description}</p>
        </div>
        <Button size="lg" className="w-full" asChild>
          <a href="/auth/login">{ui.done.action}</a>
        </Button>
      </Shell>
    )
  }

  const fields = [
    { ...ui.fields[0]!, value: password, set: setPassword },
    { ...ui.fields[1]!, value: confirm, set: setConfirm },
  ]
  const checks = passwordRequirementChecks(password, ui.rules)

  return (
    <Shell identifier={email}>
      <div className="flex flex-col gap-1">
        <h1 className="text-xl font-semibold tracking-[-0.01em]">{ui.title}</h1>
        <p className="text-sm text-ink-2">{ui.description}</p>
      </div>
      <form onSubmit={submit} noValidate>
        <input type="hidden" name="username" autoComplete="username" value={email} readOnly />
        <FieldGroup>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {fields.map((field, index) => (
            <Field key={field.name} data-invalid={error ? true : undefined}>
              <FieldLabel htmlFor={`activation-${field.name}`}>{field.label}</FieldLabel>
              <InputGroup>
                <InputGroupInput
                  id={`activation-${field.name}`}
                  type={visible ? 'text' : 'password'}
                  autoComplete={field.autocomplete}
                  autoFocus={index === 0}
                  aria-describedby={index === 0 ? 'activation-password-requirements' : undefined}
                  required
                  value={field.value}
                  disabled={pending}
                  onChange={(event) => field.set(event.target.value)}
                />
                {index === 0 ? (
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      size="icon-xs"
                      aria-label={visible ? '숨기기' : '보기'}
                      onClick={() => setVisible((current) => !current)}
                    >
                      {visible ? <EyeOffIcon /> : <EyeIcon />}
                    </InputGroupButton>
                  </InputGroupAddon>
                ) : null}
              </InputGroup>
              {index === 0 ? (
                <ul id="activation-password-requirements" className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
                  {ui.requirements.map((requirement, requirementIndex) => {
                    const satisfied = checks[requirementIndex]?.satisfied === true
                    const Icon = satisfied ? CheckIcon : CircleIcon
                    return (
                      <li
                        key={checks[requirementIndex]?.key ?? requirement}
                        className={`inline-flex items-center gap-1 transition-colors ${satisfied ? 'text-ok-text' : 'text-ink-3'}`}
                      >
                        <Icon className="size-3 shrink-0" aria-hidden="true" />
                        <span>{requirement}</span>
                        <span className="sr-only">{satisfied ? '충족' : '미충족'}</span>
                      </li>
                    )
                  })}
                </ul>
              ) : null}
            </Field>
          ))}
          <Field>
            <Button type="submit" size="lg" className="w-full" disabled={pending || !password || !confirm}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              {ui.submit.label}
            </Button>
          </Field>
        </FieldGroup>
      </form>
    </Shell>
  )
}

function Shell({ identifier, children }: { identifier?: string; children: React.ReactNode }) {
  return (
    // The same frame as the sign-in card: the pure base, one hairline card, no shadow.
    <main className="flex min-h-svh items-center justify-center bg-background p-0 sm:p-6">
      <div className="w-full max-w-[440px] overflow-hidden bg-background sm:rounded-xl sm:border">
        <div className="flex items-center justify-center gap-2 py-7">
          <BrandMark className="size-[18px] text-ink" />
          <span className="text-md font-semibold tracking-[-0.01em]">WorkPass</span>
        </div>
        <Separator />
        <div className="flex flex-col gap-6 px-6 pt-6 pb-8 sm:px-10">
          {identifier ? (
            <div className="flex justify-center">
              <div className="flex h-9 max-w-full items-center gap-2 rounded-full bg-surface-2 px-3.5 text-sm">
                <UserIcon className="size-4 shrink-0 text-ink-3" />
                <span className="truncate">{identifier}</span>
              </div>
            </div>
          ) : null}
          {children}
        </div>
      </div>
    </main>
  )
}
