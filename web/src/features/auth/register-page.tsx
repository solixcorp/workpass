import { useQuery } from '@tanstack/react-query'
import { useRef, useState, type FormEvent } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { LoadingScreen } from '@/components/loading-screen'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch, NetworkError } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { answered, registrationProblems, type PublicRegistrationConfig, type RegistrationErrors } from '@/lib/registration'

const SIGN_IN = '/auth/login'

function ToSignIn({ label = '로그인으로 돌아가기' }: { label?: string }) {
  return (
    <Button size="lg" className="w-full" asChild>
      <a href={SIGN_IN}>{label}</a>
    </Button>
  )
}

/** Making one's own account, when the organization lets people. */
export function RegisterPage() {
  const config = useQuery({ queryKey: ['registration', 'config'], queryFn: () => apiFetch<PublicRegistrationConfig>('/api/registration/config') })
  // How it goes on, by the server's answer: the setting may have changed while the form was open.
  const [sent, setSent] = useState<{ mode: 'approval' | 'activation'; email: string } | null>(null)

  if (config.isPending) return <LoadingScreen />
  if (config.error) {
    return (
      <AuthShell title="화면을 불러오지 못했어요" description="연결을 확인한 뒤 다시 시도해 주세요.">
        <Button size="lg" className="w-full" disabled={config.isFetching} onClick={() => void config.refetch()}>
          {config.isFetching ? <Spinner data-icon="inline-start" /> : null}
          다시 시도
        </Button>
      </AuthShell>
    )
  }
  if (sent) {
    // The same words whether or not the address has an account already: the page must not tell.
    return (
      <AuthShell
        step={1}
        title={sent.mode === 'approval' ? '신청을 보냈어요' : '메일을 확인해 주세요'}
        description={
          sent.mode === 'approval'
            ? '관리자가 승인하면 비밀번호를 정하는 링크를 받아요. 링크에서 비밀번호를 정하면 로그인할 수 있어요.'
            : '비밀번호를 정하는 링크를 메일로 보내요. 링크에서 비밀번호를 정하면 로그인할 수 있어요.'
        }
        account={{ identifier: sent.email }}
      >
        <p className="text-center text-[13px] text-balance break-keep text-ink-2">
          이미 WorkPass를 쓰고 있는 주소라면 새 링크가 가지 않아요. {sent.mode === 'approval' ? '오래 기다려도 소식이 없으면 관리자에게 물어보세요.' : '메일이 오지 않으면 스팸함을 보거나 관리자에게 물어보세요.'}
        </p>
        <ToSignIn />
      </AuthShell>
    )
  }
  if (!config.data.enabled) {
    return (
      <AuthShell title="지금은 계정을 만들 수 없어요" description="계정이 필요하면 조직의 관리자에게 요청해 주세요.">
        <ToSignIn />
      </AuthShell>
    )
  }
  return <RegisterForm config={config.data} onSent={setSent} />
}

function RegisterForm({ config, onSent }: { config: PublicRegistrationConfig; onSent: (sent: { mode: 'approval' | 'activation'; email: string }) => void }) {
  const form = useRef<HTMLFormElement>(null)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})
  const [errors, setErrors] = useState<RegistrationErrors | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    setFailure(null)
    const problems = registrationProblems({ name, email, values }, config.fields)
    setErrors(problems)
    if (problems) {
      const first = problems.name ? 'register-name' : problems.email ? 'register-email' : `register-field-${Object.keys(problems.fields)[0]}`
      form.current?.querySelector<HTMLInputElement>(`#${CSS.escape(first)}`)?.focus()
      return
    }
    setPending(true)
    try {
      const fields = answered(config.fields.map((field) => ({ attributeKey: field.key })), values)
      const { mode } = await apiFetch<{ mode: 'approval' | 'activation' }>('/api/registration/submit', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), email: email.trim(), fields }),
      })
      onSent({ mode, email: email.trim() })
    } catch (cause) {
      setFailure(cause instanceof NetworkError ? '연결이 끊겼어요. 인터넷을 확인한 뒤 다시 시도해 주세요.' : koreanText(cause, '신청을 보내지 못했어요. 잠시 후 다시 시도해 주세요.'))
      setPending(false)
    }
  }

  return (
    <AuthShell
      title="계정 만들기"
      description={config.requireAdminApproval ? '신청하면 관리자가 확인한 뒤 계정을 만들어 드려요.' : '이메일로 비밀번호를 정하는 링크를 보내 드려요.'}
    >
      <form ref={form} onSubmit={submit} noValidate>
        <FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <TextField id="register-name" label="이름" autoComplete="name" maxLength={128} autoFocus value={name} error={errors?.name} disabled={pending} onChange={setName} />
          <TextField id="register-email" label="이메일" type="email" autoComplete="email" maxLength={254} value={email} error={errors?.email} disabled={pending} onChange={setEmail} />
          {config.fields.map((field) => (
            <TextField
              key={field.key}
              id={`register-field-${field.key}`}
              label={field.required ? field.label : `${field.label} (선택)`}
              maxLength={512}
              placeholder={field.placeholder}
              value={values[field.key] ?? ''}
              error={errors?.fields[field.key]}
              disabled={pending}
              onChange={(value) => setValues((current) => ({ ...current, [field.key]: value }))}
            />
          ))}
          <Field>
            <Button type="submit" size="lg" className="w-full" disabled={pending}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              {config.requireAdminApproval ? '신청하기' : '계정 만들기'}
            </Button>
          </Field>
        </FieldGroup>
      </form>
      <Button variant="link" size="sm" className="h-8 self-center text-[13px] text-ink-2 hover:text-ink" asChild>
        <a href={SIGN_IN}>이미 계정이 있어요</a>
      </Button>
    </AuthShell>
  )
}

function TextField({ id, label, error, onChange, ...props }: Omit<React.ComponentProps<typeof Input>, 'onChange'> & { id: string; label: string; error?: string; onChange: (value: string) => void }) {
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input id={id} aria-invalid={error ? true : undefined} aria-describedby={error ? `${id}-error` : undefined} onChange={(event) => onChange(event.target.value)} {...props} />
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
