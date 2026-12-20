import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
} from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

type SettingEntry = {
  key: string
  group: string
  label: string
  description: string
  type: 'enum' | 'int' | 'number' | 'text'
  options?: Array<{ value: string; label: string }>
  min?: number
  max?: number
  step?: number
  maxLength?: number
  unit?: string
  default: string
  value: string
  source: 'admin' | 'env' | 'default'
  updatedAt: string | null
}

type SettingsResponse = {
  groups: Array<{ id: string; label: string; description: string }>
  settings: SettingEntry[]
}

const SOURCE_LABELS: Record<SettingEntry['source'], string> = {
  admin: '관리자 설정',
  env: '배포 설정',
  default: '기본값',
}

const settingsKey = ['admin', 'settings'] as const

type PasswordRulesResponse = {
  title: string
  description: string
  fields: Array<{ name: string; label: string; min: number; max: number; unit: string; value: number }>
  stored: boolean
  effective: Record<string, number>
  otherPolicies: number
}

const rulesKey = ['admin', 'password-rules'] as const

function PasswordRulesCard() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useQuery({
    queryKey: rulesKey,
    queryFn: () => apiFetch<PasswordRulesResponse>('/api/admin/password-rules'),
  })
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [failure, setFailure] = useState<string | null>(null)

  const save = useMutation({
    mutationFn: (values: Record<string, number>) =>
      apiFetch('/api/admin/password-rules', { method: 'PUT', body: JSON.stringify({ values }) }),
    onSuccess: async () => {
      setFailure(null)
      setDraft({})
      toast.success('비밀번호 규칙을 저장했어요.')
      await queryClient.invalidateQueries({ queryKey: rulesKey })
    },
    onError: (cause: unknown) =>
      setFailure(cause instanceof ApiError ? cause.message : '저장하지 못했어요.'),
  })

  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>비밀번호 규칙을 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (isPending) return <Skeleton className="h-64 rounded-lg" />

  const changed = data.fields.filter(
    (field) => draft[field.name] !== undefined && draft[field.name] !== String(field.value),
  )

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{data.title}</h2>
        <p className="text-[13px] text-ink-2">{data.description}</p>
      </div>
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      {data.otherPolicies > 0 ? (
        <Alert>
          <AlertDescription>
            같은 단계에 다른 비밀번호 정책 {data.otherPolicies}개가 연결돼 있어요. 활성화
            화면에는 그중 가장 엄격한 값이 적용돼요.
          </AlertDescription>
        </Alert>
      ) : null}
      <div className="flex flex-col divide-y rounded-lg border">
        {data.fields.map((field) => (
          <Field key={field.name} orientation="horizontal" className="justify-between gap-4 px-4 py-3">
            <FieldLabel htmlFor={`rule-${field.name}`} className="text-sm">
              {field.label}
            </FieldLabel>
            <div className="flex shrink-0 items-center gap-2">
              <Input
                id={`rule-${field.name}`}
                type="number"
                inputMode="numeric"
                className="w-28"
                min={field.min}
                max={field.max}
                value={draft[field.name] ?? String(field.value)}
                disabled={save.isPending}
                onChange={(event) => setDraft({ ...draft, [field.name]: event.target.value })}
              />
              <span className="text-sm text-ink-2">{field.unit}</span>
            </div>
          </Field>
        ))}
      </div>
      <div className="flex justify-end">
        <Button
          disabled={changed.length === 0 || save.isPending}
          onClick={() =>
            save.mutate(Object.fromEntries(changed.map((field) => [field.name, Number(draft[field.name])])))
          }
        >
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </div>
    </section>
  )
}

export function SettingsPage() {
  const { data, isPending, error } = useQuery({
    queryKey: settingsKey,
    queryFn: () => apiFetch<SettingsResponse>('/api/admin/settings'),
  })

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="설정" description="서비스 전체에 적용되는 동작과 비밀번호 규칙을 정해요." />
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>설정을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <div className="flex flex-col gap-4">
          {Array.from({ length: 3 }, (_, index) => (
            <Skeleton key={index} className="h-40 rounded-lg" />
          ))}
        </div>
      ) : (
        data.groups.map((group) => {
          const entries = data.settings.filter((entry) => entry.group === group.id)
          if (entries.length === 0) return null
          return (
            <section key={group.id} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1">
                <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{group.label}</h2>
                <p className="text-[13px] text-ink-2">{group.description}</p>
              </div>
              <div className="flex flex-col divide-y rounded-lg border">
                {entries.map((entry) => (
                  <SettingField key={`${entry.key}:${entry.value}:${entry.source}`} entry={entry} />
                ))}
              </div>
            </section>
          )
        })
      )}
      <PasswordRulesCard />
    </div>
  )
}

function SettingField({ entry }: { entry: SettingEntry }) {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState(entry.value)
  const [error, setError] = useState<string | null>(null)
  const id = `setting-${entry.key}`
  const dirty = draft !== entry.value

  const refresh = () => queryClient.invalidateQueries({ queryKey: settingsKey })
  const failure = (cause: unknown) =>
    setError(cause instanceof ApiError ? cause.message : '저장하지 못했어요.')

  const save = useMutation({
    mutationFn: (value: string) =>
      apiFetch(`/api/admin/settings/${entry.key}`, { method: 'PUT', body: JSON.stringify({ value }) }),
    onSuccess: async () => {
      setError(null)
      toast.success(`${entry.label}을(를) 저장했어요.`)
      await refresh()
    },
    onError: failure,
  })

  const reset = useMutation({
    mutationFn: () => apiFetch(`/api/admin/settings/${entry.key}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setError(null)
      toast.success('기본 동작으로 되돌렸어요.')
      await refresh()
    },
    onError: failure,
  })

  const busy = save.isPending || reset.isPending

  return (
    <Field data-invalid={error ? true : undefined} className="gap-3 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
        <FieldContent className="flex-[1_1_240px]">
          <div className="flex flex-wrap items-center gap-2">
            <FieldLabel htmlFor={id} className="text-sm">
              {entry.label}
            </FieldLabel>
            <Badge variant={entry.source === 'admin' ? 'secondary' : 'outline'}>
              {SOURCE_LABELS[entry.source]}
            </Badge>
          </div>
          <FieldDescription>
            {entry.description}
            {entry.updatedAt ? (
              <span className="mt-0.5 block text-xs text-ink-3 tabular-nums">{formatDateTime(entry.updatedAt)}에 변경됨</span>
            ) : null}
          </FieldDescription>
        </FieldContent>
        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto sm:shrink-0">
          {entry.type === 'enum' ? (
            <Select value={draft} onValueChange={setDraft} disabled={busy}>
              <SelectTrigger id={id} className="w-full sm:w-52">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {entry.options?.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          ) : entry.type === 'text' ? (
            <Input
              id={id}
              className="w-full sm:w-52"
              maxLength={entry.maxLength}
              aria-invalid={error ? true : undefined}
              value={draft}
              disabled={busy}
              onChange={(event) => setDraft(event.target.value)}
            />
          ) : (
            <div className="flex items-center gap-2">
              <Input
                id={id}
                type="number"
                inputMode="decimal"
                className="w-32"
                min={entry.min}
                max={entry.max}
                step={entry.step ?? 1}
                aria-invalid={error ? true : undefined}
                value={draft}
                disabled={busy}
                onChange={(event) => setDraft(event.target.value)}
              />
              {entry.unit ? <span className="text-sm text-ink-2">{entry.unit}</span> : null}
            </div>
          )}
          <Button disabled={!dirty || busy} onClick={() => save.mutate(draft)}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
          {entry.source === 'admin' ? (
            <Button variant="outline" disabled={busy} onClick={() => reset.mutate()}>
              되돌리기
            </Button>
          ) : null}
        </div>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
    </Field>
  )
}
