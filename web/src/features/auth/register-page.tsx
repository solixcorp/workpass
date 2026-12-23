import { useQuery } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'

type RegistrationField = { key: string; label: string; required: boolean; placeholder?: string }
type RegistrationConfig = { enabled: boolean; fields: RegistrationField[]; requireAdminApproval: boolean }

export function RegisterPage() {
  const config = useQuery({ queryKey: ['registration', 'config'], queryFn: () => apiFetch<RegistrationConfig>('/api/registration/config') })
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)
  const [pending, setPending] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError(''); setPending(true)
    try {
      await apiFetch('/api/registration/submit', { method: 'POST', body: JSON.stringify({ name, email, fields: values }) })
      setDone(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '가입 요청을 보내지 못했어요. 잠시 후 다시 시도해 주세요.')
    } finally { setPending(false) }
  }

  if (config.isPending) return <AuthShell title="가입 정보를 불러오고 있어요." />
  if (config.error || !config.data?.enabled) return <AuthShell title="지금은 가입할 수 없어요." description="조직 관리자에게 가입 가능 여부를 문의해 주세요." />
  if (done) return <AuthShell title="가입 요청을 접수했어요." description={config.data.requireAdminApproval ? '관리자가 요청을 확인한 뒤 안내해 드려요.' : '이메일로 비밀번호 설정 링크를 보내 드려요. 메일함을 확인해 주세요.'}>
    <Button className="w-full" asChild><a href="/auth/login">로그인으로 돌아가기</a></Button>
  </AuthShell>

  return <AuthShell title="WorkPass 계정 만들기" description="정보를 입력하면 계정 활성화 안내를 보내 드려요.">
    <form onSubmit={submit} className="flex flex-col gap-4">
      {error ? <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert> : null}
      <FieldGroup>
        <Field><FieldLabel htmlFor="register-name">이름</FieldLabel><Input id="register-name" autoComplete="name" maxLength={128} required value={name} onChange={event => setName(event.target.value)} /></Field>
        <Field><FieldLabel htmlFor="register-email">이메일</FieldLabel><Input id="register-email" type="email" autoComplete="email" maxLength={254} required value={email} onChange={event => setEmail(event.target.value)} /></Field>
        {config.data.fields.map(field => <Field key={field.key}><FieldLabel htmlFor={`registration-${field.key}`}>{field.label}{field.required ? ' *' : ''}</FieldLabel><Input id={`registration-${field.key}`} required={field.required} maxLength={512} placeholder={field.placeholder} value={values[field.key] ?? ''} onChange={event => setValues(current => ({ ...current, [field.key]: event.target.value }))} /></Field>)}
      </FieldGroup>
      <Button className="w-full" disabled={pending}>{pending ? '보내고 있어요…' : '가입 요청하기'}</Button>
      <p className="text-center text-sm text-ink-2">이미 계정이 있나요? <a className="font-medium text-ink underline underline-offset-4" href="/auth/login">로그인해요</a></p>
    </form>
  </AuthShell>
}
