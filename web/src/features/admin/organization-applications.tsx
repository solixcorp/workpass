import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldContent, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { PROTOCOL_LABELS } from '@/lib/integrations'

type Application = { id: string; name: string; slug: string; protocol: string; enabled: boolean; protected: boolean }

export function OrganizationAppPicker({ value, onChange, disabled = false }: {
  value: string[]
  onChange: (ids: string[]) => void
  disabled?: boolean
}) {
  const id = useId()
  const [search, setSearch] = useState('')
  const applications = useQuery({
    queryKey: ['admin', 'applications'],
    queryFn: async () => (await apiFetch<{ applications: Application[] }>('/api/admin/applications')).applications,
  })
  const selectable = (applications.data ?? []).filter((app) => !app.protected)
  const shown = selectable.filter((app) => `${app.name} ${app.slug}`.toLowerCase().includes(search.toLowerCase()))

  return (
    <FieldSet className="gap-3" disabled={disabled}>
      <FieldLegend variant="label">허용 앱 <span className="font-normal text-ink-3 tabular-nums">{value.length}개 선택</span></FieldLegend>
      <FieldDescription>선택한 앱만 이용할 수 있어요. 선택하지 않으면 업무 앱을 이용할 수 없어요. WorkPass의 내 정보와 보안 설정은 항상 이용할 수 있어요.</FieldDescription>
      {applications.isPending ? <Skeleton className="h-24" /> : applications.error ? (
        <Alert variant="destructive"><AlertDescription>앱 목록을 불러오지 못했어요. 잠시 후 다시 시도하세요.</AlertDescription></Alert>
      ) : selectable.length === 0 ? (
        <p className="text-sm text-ink-2">등록된 업무 앱이 없어요. 앱을 등록한 뒤 이 조직의 관리 화면에서 선택하세요.</p>
      ) : (
        <>
          <Input aria-label="허용할 앱 검색" placeholder="앱 이름으로 검색" value={search} onChange={(event) => setSearch(event.target.value)} />
          <div className="max-h-48 divide-y overflow-y-auto rounded-md border px-3">
            {shown.map((app) => (
              <Field key={app.id} orientation="horizontal" className="py-2.5">
                <Checkbox
                  id={`${id}-${app.id}`}
                  aria-label={app.name}
                  checked={value.includes(app.id)}
                  disabled={disabled}
                  onCheckedChange={(checked) => onChange(checked === true ? [...value, app.id] : value.filter((selected) => selected !== app.id))}
                />
                <FieldContent>
                  <FieldLabel htmlFor={`${id}-${app.id}`} className="flex-wrap">
                    {app.name}
                    <Badge variant="outline">{PROTOCOL_LABELS[app.protocol] ?? app.protocol.toUpperCase()}</Badge>
                    {!app.enabled ? <span className="text-xs text-ink-3">비활성</span> : null}
                  </FieldLabel>
                </FieldContent>
              </Field>
            ))}
            {shown.length === 0 ? <p className="py-3 text-sm text-ink-2">검색 결과가 없어요.</p> : null}
          </div>
        </>
      )}
    </FieldSet>
  )
}

export function OrganizationApplications({ accountId, applicationIds }: { accountId: string; applicationIds: string[] }) {
  const queryClient = useQueryClient()
  const [selected, setSelected] = useState(applicationIds)
  const changed = selected.length !== applicationIds.length || selected.some((id) => !applicationIds.includes(id))
  const save = useMutation({
    mutationFn: () => apiFetch(`/api/admin/accounts/${accountId}/applications`, { method: 'PUT', body: JSON.stringify({ applicationIds: selected }) }),
    onSuccess: async () => {
      toast.success('허용 앱을 저장했어요.')
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['admin', 'account', accountId] }),
        queryClient.invalidateQueries({ queryKey: ['applications'] }),
      ])
    },
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '허용 앱을 저장하지 못했어요. 다시 시도하세요.'),
  })
  return (
    <section className="flex flex-col gap-3">
      <OrganizationAppPicker value={selected} onChange={setSelected} disabled={save.isPending} />
      <div className="flex justify-end">
        <Button size="sm" variant="outline" disabled={save.isPending || !changed} onClick={() => save.mutate()}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}허용 앱 저장
        </Button>
      </div>
    </section>
  )
}
