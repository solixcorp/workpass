import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useLayoutEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { sessionQuery, stepUpQuery } from '@/lib/queries'
import { setProfileAsking } from './profile-asking'
import { answered, type MissingField } from '@/lib/registration'

const profileKey = ['me', 'progressive-profile'] as const
const profilePath = '/api/me/progressive-profile'

/** Which questions this person put off. It lasts for the tab, so the next visit asks again. */
const LATER = 'workpass.profile-later'
const laterMark = (userId: string, fields: readonly MissingField[]) => `${userId}:${fields.map((field) => field.id).join()}`
function readLater(): string | null {
  try {
    return sessionStorage.getItem(LATER)
  } catch {
    return null
  }
}

/** Asks after sign-in for what the organization still wants to know. A security step that is due always comes first. */
export function ProgressiveProfileBannerOrDialog() {
  const { data: session } = useQuery(sessionQuery)
  const stepUp = useQuery(stepUpQuery)
  const secure = stepUp.data?.required === false
  const { data, isLoading } = useQuery({
    queryKey: profileKey,
    queryFn: () => apiFetch<{ missingFields: MissingField[] }>(profilePath),
    enabled: Boolean(session) && secure,
    retry: false,
  })
  const [later, setLater] = useState(readLater)

  const fields = data?.missingFields ?? []
  const mark = laterMark(session?.user.id ?? '', fields)
  const putOff = (value = mark) => {
    setLater(value)
    try {
      sessionStorage.setItem(LATER, value)
    } catch {
      // Without storage it is asked again after a reload.
    }
  }

  // A required question comes back even when the optional ones were put off.
  const open = Boolean(session) && secure && fields.length > 0 && later !== mark
  const asking = open || (Boolean(session) && (stepUp.isPending || isLoading))
  useLayoutEffect(() => {
    setProfileAsking(asking)
    return () => setProfileAsking(false)
  }, [asking])

  if (!session || !open) return null
  return <ProfileDialog fields={fields} onLater={() => putOff()} onSaved={(rest) => putOff(laterMark(session.user.id, rest))} />
}

function ProfileDialog({ fields, onLater, onSaved }: { fields: MissingField[]; onLater: () => void; onSaved: (rest: MissingField[]) => void }) {
  const queryClient = useQueryClient()
  const [values, setValues] = useState<Record<string, string>>({})
  const [missing, setMissing] = useState<ReadonlySet<string>>(new Set())
  const answers = answered(fields, values)

  const save = useMutation({
    mutationFn: () => apiFetch<{ missingFields: MissingField[] }>(profilePath, { method: 'POST', body: JSON.stringify({ values: answers }) }),
    onSuccess: (result) => {
      toast.success('프로필에 저장했어요.')
      // What is left was optional and passed over just now.
      if (!result.missingFields.some((field) => field.required)) onSaved(result.missingFields)
      queryClient.setQueryData(profileKey, result)
      setValues({})
    },
  })
  // The answers are wanted, but a server that cannot take them must not keep the person out of their apps.
  const unsaveable = save.isError && !(save.error instanceof ApiError && save.error.status === 400)
  const closable = !save.isPending && (unsaveable || !fields.some((field) => field.required))

  function submit(event: FormEvent) {
    event.preventDefault()
    const open = fields.filter((field) => field.required && !answers[field.attributeKey]).map((field) => field.id)
    setMissing(new Set(open))
    if (open.length) document.getElementById(`profile-${open[0]}`)?.focus()
    else save.mutate()
  }

  return (
    <Dialog open onOpenChange={(next) => !next && closable && onLater()}>
      <DialogContent className="sm:max-w-md" showCloseButton={closable} onInteractOutside={(event) => event.preventDefault()}>
        <DialogHeader>
          <DialogTitle>몇 가지만 알려 주세요</DialogTitle>
          <DialogDescription>조직에서 프로필에 필요한 정보를 요청했어요.{closable ? ' 지금 답하지 않아도 돼요.' : ''}</DialogDescription>
        </DialogHeader>
        <form id="progressive-profile" onSubmit={submit} noValidate>
          <FieldGroup>
            {fields.map((field) => {
              const id = `profile-${field.id}`
              const invalid = missing.has(field.id) && !answers[field.attributeKey]
              const set = (value: string) => setValues((current) => ({ ...current, [field.attributeKey]: value }))
              return (
                <Field key={field.id} data-invalid={invalid || undefined}>
                  <FieldLabel htmlFor={id}>{field.required ? field.label : `${field.label} (선택)`}</FieldLabel>
                  {field.fieldType === 'select' ? (
                    <Select value={values[field.attributeKey] ?? ''} onValueChange={set} disabled={save.isPending}>
                      <SelectTrigger id={id} className="w-full" aria-invalid={invalid || undefined}>
                        <SelectValue placeholder="선택" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {field.options.map((option) => (
                            <SelectItem key={option} value={option}>
                              {option}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  ) : (
                    <Input id={id} maxLength={512} aria-invalid={invalid || undefined} disabled={save.isPending} value={values[field.attributeKey] ?? ''} onChange={(event) => set(event.target.value)} />
                  )}
                  {field.description ? <FieldDescription>{field.description}</FieldDescription> : null}
                  {invalid ? <FieldError>이 항목은 꼭 답해야 해요.</FieldError> : null}
                </Field>
              )
            })}
            {save.isError ? <FieldError>{koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하거나 나중에 답해 주세요.')}</FieldError> : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          {closable ? (
            <Button type="button" variant="outline" onClick={onLater}>
              나중에 하기
            </Button>
          ) : null}
          <Button type="submit" form="progressive-profile" disabled={save.isPending || Object.keys(answers).length === 0}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
