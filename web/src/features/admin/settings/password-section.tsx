import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { SaveBar, SettingSection } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { FieldError } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { passwordSentence, withParticle, type PasswordRules } from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'

type RulesResponse = {
  fields: Array<{ name: keyof PasswordRules; label: string; min: number; max: number; unit: string; value: number }>
  effective: PasswordRules
  otherPolicies: number
}

const rulesKey = ['admin', 'password-rules'] as const

export function PasswordSection() {
  const { data, isPending } = useQuery({ queryKey: rulesKey, queryFn: () => apiFetch<RulesResponse>('/api/admin/password-rules') })
  return (
    <SettingSection title="비밀번호 규칙" description="비밀번호를 새로 정할 때 지켜야 해요. 이미 쓰는 비밀번호는 그대로예요.">
      {data ? (
        <RulesForm data={data} />
      ) : isPending ? (
        <Skeleton className="h-48 rounded-lg" />
      ) : (
        <Alert variant="destructive">
          <AlertDescription>비밀번호 규칙을 불러오지 못했어요.</AlertDescription>
        </Alert>
      )}
    </SettingSection>
  )
}

function RulesForm({ data }: { data: RulesResponse }) {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Partial<Record<keyof PasswordRules, string>>>({})
  const [wrong, setWrong] = useState<{ name: keyof PasswordRules | null; text: string } | null>(null)
  const typed = (field: RulesResponse['fields'][number]) => draft[field.name] ?? String(field.value)
  const valid = (field: RulesResponse['fields'][number]) => {
    const value = Number(typed(field))
    return typed(field).trim() !== '' && Number.isInteger(value) && value >= field.min && value <= field.max
  }
  const changed = data.fields.filter((field) => typed(field) !== String(field.value))
  // While a number is being typed the sentence keeps the last one that makes sense.
  const rules = Object.fromEntries(data.fields.map((field) => [field.name, valid(field) ? Number(typed(field)) : field.value])) as PasswordRules
  const [length, ...kinds] = data.fields

  const save = useMutation({
    mutationFn: (values: Record<string, number>) => apiFetch('/api/admin/password-rules', { method: 'PUT', body: JSON.stringify({ values }) }),
    onSuccess: async () => {
      toast.success('비밀번호 규칙을 바꿨어요.')
      await queryClient.invalidateQueries({ queryKey: rulesKey })
      setDraft({})
    },
    onError: (cause: unknown) => setWrong({ name: null, text: koreanText(cause, '저장하지 못했어요. 잠시 후 다시 시도하세요.') }),
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (save.isPending || changed.length === 0) return
    const bad = data.fields.find((field) => !valid(field))
    if (bad) {
      setWrong({ name: bad.name, text: `${withParticle(bad.label, '은', '는')} ${bad.min}에서 ${bad.max} 사이로 입력해 주세요.` })
      event.currentTarget.querySelector<HTMLInputElement>(`#rule-${bad.name}`)?.focus()
      return
    }
    setWrong(null)
    save.mutate(Object.fromEntries(changed.map((field) => [field.name, Number(typed(field))])))
  }
  function cancel() {
    setDraft({})
    setWrong(null)
  }

  const input = (field: RulesResponse['fields'][number], className: string) => (
    <div className="flex items-center gap-2">
      <Input
        id={`rule-${field.name}`}
        inputMode="numeric"
        autoComplete="off"
        className={className}
        aria-invalid={wrong?.name === field.name ? true : undefined}
        aria-describedby={wrong?.name === field.name ? 'rule-error' : undefined}
        value={typed(field)}
        readOnly={save.isPending}
        onChange={(event) => {
          setWrong(null)
          setDraft({ ...draft, [field.name]: event.target.value })
        }}
      />
      <span className="shrink-0 text-sm text-ink-2">{field.unit}</span>
    </div>
  )

  return (
    <>
      <form
        noValidate
        onSubmit={submit}
        onKeyDown={(event) => {
          if (event.key !== 'Escape' || changed.length === 0 || save.isPending) return
          event.preventDefault()
          cancel()
        }}
        className="flex flex-col divide-y rounded-lg border"
      >
        <p aria-live="polite" className="px-4 py-3.5 text-sm font-medium text-ink">
          {passwordSentence(rules)}
        </p>
        <div className="flex flex-col gap-5 px-4 py-4">
          {length ? (
            <div className="flex flex-col gap-1.5">
              <label htmlFor={`rule-${length.name}`} className="text-[13px] font-medium text-ink">
                {length.label}
              </label>
              {input({ ...length, unit: '자 이상' }, 'w-20 max-sm:min-h-10')}
            </div>
          ) : null}
          <div role="group" aria-label="꼭 넣을 글자" className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4">
            {kinds.map((field) => (
              <div key={field.name} className="flex flex-col gap-1.5">
                <label htmlFor={`rule-${field.name}`} className="text-[13px] font-medium text-ink">
                  {field.label}
                </label>
                {input({ ...field, unit: '개 이상' }, 'w-16 max-sm:min-h-10')}
              </div>
            ))}
          </div>
          {wrong ? <FieldError id="rule-error">{wrong.text}</FieldError> : null}
          {changed.length ? <SaveBar saving={save.isPending} onCancel={cancel} /> : null}
        </div>
      </form>
      {data.otherPolicies > 0 ? (
        <Alert>
          <AlertDescription>
            <span>
              다른 비밀번호 정책 {data.otherPolicies}개와 함께 가장 엄격한 값이 적용돼서, 지금은 {passwordSentence(data.effective)} <Link to="/admin/policies">정책 보기</Link>
            </span>
          </AlertDescription>
        </Alert>
      ) : null}
    </>
  )
}
