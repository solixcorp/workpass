import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { PlusIcon, XIcon } from 'lucide-react'
import { useRef, useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { FieldError } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { samlAttributesKey, samlAttributesQuery, type SamlAttributes } from '@/lib/integrations'
import { useAdminAccess } from '@/lib/use-admin-access'
import { Section, SettingRow } from './parts'

const MAX_MAPPINGS = 32

const SOURCE_LABELS: Record<string, string> = {
  name: '이름',
  email: '이메일',
  phoneNumber: '휴대전화 번호 (+82 형식)',
  telegramUsername: '텔레그램 사용자 이름',
  picture: '프로필 사진 (주소)',
  groups: '소속 그룹',
  userId: '사용자 ID',
}

type Row = { id: number; source: string; name: string }

type Failure = { message: string; index: number | null; reason: string | null }

function failureOf(error: unknown): Failure {
  if (error instanceof ApiError && /[가-힣]/.test(error.message)) {
    const body = error.body as { index?: unknown; reason?: unknown } | null
    return {
      message: error.message,
      index: typeof body?.index === 'number' && Number.isInteger(body.index) ? body.index : null,
      reason: typeof body?.reason === 'string' ? body.reason : null,
    }
  }
  return { message: '저장하지 못했어요.', index: null, reason: null }
}

/** The attributes this SAML app receives besides the system's own: which user field goes out under which Name. */
export function SamlAttributesPanel({ slug }: { slug: string }) {
  const { can } = useAdminAccess()
  const { data, isPending, error } = useQuery(samlAttributesQuery(slug))
  if (error) {
    return (
      <Section title="보내는 속성">
        <div className="py-5">
          <Alert variant="destructive">
            <AlertDescription>보내는 속성을 불러오지 못했어요.</AlertDescription>
          </Alert>
        </div>
      </Section>
    )
  }
  if (isPending) return <Skeleton className="h-48 rounded-lg" />
  if (!can('PUT', `/api/admin/applications/${slug}/saml-attributes`)) {
    return (
      <Section title="보내는 속성">
        <SettingRow title="사용자 정보" description="이 앱의 SAML 응답에 담아 보내는 사용자 항목과 속성 이름(Name)이에요.">
          {data.mappings.length === 0 ? (
            <p className="text-sm text-ink-2">보내는 항목이 없어요.</p>
          ) : (
            <ul className="flex flex-col gap-1.5">
              {data.mappings.map((mapping) => (
                <li key={`${mapping.source} ${mapping.name}`} className="flex flex-wrap gap-x-2 text-sm">
                  <span className="text-ink">{SOURCE_LABELS[mapping.source] ?? mapping.source}</span>
                  <span className="break-all font-mono text-[13px] text-ink-2">{mapping.name}</span>
                </li>
              ))}
            </ul>
          )}
        </SettingRow>
      </Section>
    )
  }
  return <SamlAttributesForm key={JSON.stringify(data)} slug={slug} data={data} />
}

function SamlAttributesForm({ slug, data }: { slug: string; data: SamlAttributes }) {
  const queryClient = useQueryClient()
  const nextId = useRef(data.mappings.length)
  const [rows, setRows] = useState<Row[]>(() => data.mappings.map((mapping, id) => ({ id, ...mapping })))
  const [failure, setFailure] = useState<Failure | null>(null)

  const dirty = rows.length !== data.mappings.length || rows.some((row, i) => row.source !== data.mappings[i].source || row.name.trim() !== data.mappings[i].name)

  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/applications/${slug}/saml-attributes`, {
        method: 'PUT',
        body: JSON.stringify({ mappings: rows.map((row) => ({ source: row.source, name: row.name.trim() })) }),
      }),
    onSuccess: async () => {
      toast.success('보내는 속성을 저장했어요.')
      await queryClient.invalidateQueries({ queryKey: samlAttributesKey(slug) })
    },
    onError: (cause: unknown) => setFailure(failureOf(cause)),
  })

  function change(next: Row[]) {
    setFailure(null)
    setRows(next)
  }

  function update(id: number, patch: Partial<Row>) {
    change(rows.map((row) => (row.id === id ? { ...row, ...patch } : row)))
  }

  const rowFailure = failure && failure.index !== null && failure.index < rows.length ? failure : null
  const formFailure = failure && !rowFailure ? failure : null

  return (
    <Section title="보내는 속성">
      <SettingRow
        title="사용자 정보"
        description="이 앱의 SAML 응답에 담아 보낼 사용자 항목과 속성 이름(Name)이에요. 서비스 제공자가 읽는 이름과 글자까지 똑같이 적으세요."
      >
        {data.sharedWith.length > 0 ? (
          <Alert>
            <AlertDescription>
              같은 서비스 제공자를 쓰는 다른 앱에도 적용돼요:{' '}
              {data.sharedWith.map((app, i) => (
                <span key={app.slug}>
                  {i > 0 ? ', ' : ''}
                  <Link to="/admin/applications/$slug" params={{ slug: app.slug }} className="font-medium underline underline-offset-4">
                    {app.name}
                  </Link>
                </span>
              ))}
            </AlertDescription>
          </Alert>
        ) : null}
        {rows.length === 0 ? (
          <p className="text-sm text-ink-2">보낼 항목이 없어요.</p>
        ) : (
          <div className="flex flex-col gap-3">
            {rows.map((row, index) => {
              const own = rowFailure?.index === index ? rowFailure : null
              const sourceInvalid = own?.reason === 'unknown_source'
              const nameInvalid = own !== null && !sourceInvalid
              const options = data.sources.includes(row.source) ? data.sources : [...data.sources, row.source]
              return (
                <div key={row.id} className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-2">
                    <Select value={row.source} onValueChange={(source) => update(row.id, { source })} disabled={save.isPending}>
                      <SelectTrigger aria-label={`속성 ${index + 1} 보낼 항목`} aria-invalid={sourceInvalid ? true : undefined} className="w-56 shrink-0">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {options.map((source) => (
                            <SelectItem key={source} value={source}>
                              {SOURCE_LABELS[source] ?? source}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Input
                      aria-label={`속성 ${index + 1} 이름`}
                      aria-invalid={nameInvalid ? true : undefined}
                      aria-describedby={own ? `saml-attribute-error-${row.id}` : undefined}
                      autoComplete="off"
                      spellCheck={false}
                      maxLength={256}
                      placeholder="속성 이름(Name)"
                      className="min-w-0 flex-1 font-mono text-[13px]"
                      value={row.name}
                      disabled={save.isPending}
                      onChange={(event) => update(row.id, { name: event.target.value })}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      aria-label={`속성 ${index + 1} 삭제`}
                      disabled={save.isPending}
                      onClick={() => change(rows.filter((other) => other.id !== row.id))}
                    >
                      <XIcon />
                    </Button>
                  </div>
                  {own ? <FieldError id={`saml-attribute-error-${row.id}`}>{own.message}</FieldError> : null}
                </div>
              )
            })}
          </div>
        )}
        {formFailure ? (
          <Alert variant="destructive">
            <AlertDescription>{formFailure.message}</AlertDescription>
          </Alert>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={save.isPending || rows.length >= MAX_MAPPINGS || data.sources.length === 0}
            onClick={() => change([...rows, { id: nextId.current++, source: data.sources[0], name: '' }])}
          >
            <PlusIcon data-icon="inline-start" />
            속성 추가
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!dirty || save.isPending}
            onClick={() => {
              setFailure(null)
              save.mutate()
            }}
          >
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </div>
      </SettingRow>
    </Section>
  )
}
