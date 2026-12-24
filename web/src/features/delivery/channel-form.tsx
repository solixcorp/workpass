import { useMutation } from '@tanstack/react-query'
import { ChevronDownIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { CHANNELS, fieldsOf, isRare, prepareDelivery, providerHint, startValues, withSecurity, type DeliveryView, type Draft, type FieldSpec, type Kind } from './rules'

/** The service of a channel and only the fields that service needs. */
export function ChannelForm({
  kind,
  view,
  onTouched,
  onClose,
  onSaved,
}: {
  kind: Kind
  view: DeliveryView
  onTouched: () => void
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const current = view[kind]
  const providers = view.catalog[kind]
  const [provider, setProvider] = useState(() => (providers.some((spec) => spec.id === current.provider) ? current.provider! : providers.length === 1 ? providers[0]!.id : ''))
  const [draft, setDraft] = useState<Draft>(() => ({ values: startValues(provider, current), secrets: {} }))
  const [problem, setProblem] = useState<{ field: string; text: string } | null>(null)
  const [more, setMore] = useState(false)

  // Nothing to choose: only who the message comes from can be changed.
  const fixed = providers.length === 1
  const spec = providers.find((entry) => entry.id === provider)
  const fields = provider ? fieldsOf(kind, provider, view.catalog) : []
  const stored = current.source === 'console' && current.provider === provider ? current.secretsSet : {}
  const rare = fields.filter((field) => isRare(field.key))
  const showRare = more || rare.some((field) => draft.values[field.key] || problem?.field === field.key)

  const save = useMutation({
    mutationFn: (body: object) => apiFetch(`/api/admin/delivery/${kind}`, { method: 'PUT', body: JSON.stringify(body) }),
    onSuccess: onSaved,
  })

  function edit(next: Draft) {
    setDraft(next)
    setProblem(null)
    save.reset()
    onTouched()
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (save.isPending || !spec) return
    const prepared = prepareDelivery(provider, fields, draft, current)
    setProblem(prepared.problem)
    if (prepared.problem) document.getElementById(`delivery-${prepared.problem.field}`)?.focus()
    else save.mutate(prepared.body)
  }

  const field = (entry: FieldSpec) => (
    <DeliveryField
      key={`${provider}-${entry.key}`}
      spec={entry}
      value={entry.secret ? draft.secrets[entry.key] : draft.values[entry.key]}
      stored={Boolean(stored[entry.key])}
      error={problem?.field === entry.key ? problem.text : null}
      onChange={(value) => {
        if (entry.secret) edit({ ...draft, secrets: { ...draft.secrets, [entry.key]: value } })
        else edit({ ...draft, values: entry.key === 'security' ? withSecurity(draft.values, value ?? '') : { ...draft.values, [entry.key]: value ?? '' } })
      }}
    />
  )

  return (
    <>
      <DialogHeader>
        <DialogTitle>{fixed ? '보내는 사람' : CHANNELS[kind].form}</DialogTitle>
        <DialogDescription>{fixed ? `${spec?.label ?? ''}로 보내요. 인증 코드와 알림 메일에 모두 적용돼요.` : current.source === 'deployment' ? '저장하면 서버 설정 대신 여기 적은 값을 써요. 서버에 적힌 키는 가져오지 않으니 새로 입력해 주세요.' : '저장하면 바로 이 서비스로 보내요.'}</DialogDescription>
      </DialogHeader>
      <form id="delivery-channel" noValidate onSubmit={submit}>
        <FieldGroup>
          {fixed ? null : <Field>
            <FieldLabel htmlFor="delivery-provider">서비스</FieldLabel>
            <Select
              value={provider}
              onValueChange={(next) => {
                setProvider(next)
                const values = startValues(next, current)
                // The sender belongs to the company, not to the service, so it comes along to another one.
                if (kind === 'email' && !values.from) for (const key of ['from', 'fromName', 'replyTo']) values[key] = draft.values[key] ?? ''
                edit({ values, secrets: {} })
              }}
            >
              <SelectTrigger id="delivery-provider" className="w-full max-sm:min-h-10" aria-describedby={spec ? 'delivery-provider-about' : undefined}>
                <SelectValue placeholder="서비스 고르기" />
              </SelectTrigger>
              <SelectContent position="popper">
                <SelectGroup>
                  {providers.map((entry) => (
                    <SelectItem key={entry.id} value={entry.id}>
                      {entry.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {spec ? <FieldDescription id="delivery-provider-about">{providerHint(spec)}</FieldDescription> : null}
          </Field>}
          {fields
            .filter((entry) => !isRare(entry.key) && entry.key !== 'port')
            .map((entry) =>
              entry.key === 'security' ? (
                <div key="connection" className="grid grid-cols-2 items-start gap-4">
                  {field(entry)}
                  {fields.filter(({ key }) => key === 'port').map(field)}
                </div>
              ) : (
                field(entry)
              ),
            )}
          {rare.length && !showRare ? (
            <Button type="button" variant="ghost" size="sm" className="-ml-2.5 self-start text-ink-2 max-sm:min-h-10" aria-expanded={false} onClick={() => setMore(true)}>
              <ChevronDownIcon data-icon="inline-start" />
              {rare.map((entry) => entry.label).join(', ')}
            </Button>
          ) : null}
          {showRare ? rare.map(field) : null}
        </FieldGroup>
      </form>
      {save.error ? (
        <Alert variant="destructive">
          <AlertDescription>{koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하세요.')}</AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        {spec ? (
          <Button type="submit" form="delivery-channel" aria-disabled={save.isPending || undefined}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        ) : null}
      </DialogFooter>
    </>
  )
}

function DeliveryField({
  spec,
  value,
  stored,
  error,
  onChange,
}: {
  spec: FieldSpec
  /** Null for a stored secret that is to be taken away. */
  value: string | null | undefined
  stored: boolean
  error: string | null
  onChange: (value: string | null | undefined) => void
}) {
  const id = `delivery-${spec.key}`
  const describedBy = [spec.help ? `${id}-about` : null, error ? `${id}-error` : null].filter(Boolean).join(' ') || undefined
  const removing = stored && value === null
  return (
    <Field>
      <FieldLabel htmlFor={id}>
        {spec.label}
        {spec.required || spec.type === 'select' ? null : <span className="font-normal text-ink-3"> (선택)</span>}
      </FieldLabel>
      {spec.type === 'select' ? (
        <Select value={value || spec.options?.[0]?.value} onValueChange={onChange}>
          <SelectTrigger id={id} className="w-full max-sm:min-h-10">
            <SelectValue />
          </SelectTrigger>
          <SelectContent position="popper">
            <SelectGroup>
              {spec.options?.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      ) : (
        <div className="flex items-center gap-2">
          <Input
            id={id}
            type={spec.secret ? 'password' : 'text'}
            inputMode={spec.type === 'number' ? 'numeric' : undefined}
            autoComplete={spec.secret ? 'new-password' : 'off'}
            autoCapitalize="none"
            spellCheck={false}
            className="min-w-0 flex-1 max-sm:min-h-10"
            placeholder={removing ? '저장하면 지워져요' : stored ? '저장된 값을 그대로 써요' : spec.placeholder}
            aria-invalid={error ? true : undefined}
            aria-describedby={describedBy}
            value={value ?? ''}
            onChange={(event) => onChange(event.target.value || undefined)}
          />
          {stored && !spec.required && !value ? (
            <Button type="button" variant="ghost" size="sm" className="max-sm:min-h-10" aria-label={removing ? `${spec.label} 그대로 두기` : `저장된 ${spec.label} 지우기`} onClick={() => onChange(removing ? undefined : null)}>
              {removing ? '그대로 두기' : '지우기'}
            </Button>
          ) : null}
        </div>
      )}
      {spec.help ? <FieldDescription id={`${id}-about`}>{spec.help}</FieldDescription> : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
