import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import { useAdminAccess } from '@/lib/use-admin-access'
import { EventList, RecordingEmpty, UsageSection, type DisclosureHistory, type Usage, type Visibility } from './app-usage-parts'
import { channelLabel } from './app-usage-labels'

export function AppPersonDialog({ slug, id, visibility, onClose }: {
  slug: string; id: string; visibility: Visibility; onClose: () => void
}) {
  const [page, setPage] = useState(1)
  const [revealed, setRevealed] = useState(false)
  const [ending, setEnding] = useState<'session' | 'grants' | null>(null)
  const dialog = useRef<HTMLDivElement>(null)
  const { can } = useAdminAccess()
  const queryClient = useQueryClient()
  const base = `/api/admin/applications/${encodeURIComponent(slug)}`
  const usage = useQuery({
    queryKey: ['admin', 'application-usage', slug, 'person', id],
    queryFn: () => apiFetch<Usage>(`${base}/usage?${new URLSearchParams({ person: id })}`),
  })
  const disclosures = useQuery({
    queryKey: ['admin', 'application-disclosures', slug, id, page],
    queryFn: () => apiFetch<DisclosureHistory>(`${base}/disclosures?${new URLSearchParams({ person: id, page: String(page) })}`),
  })
  // Keep values out of the shared query cache. Closing removes them from memory
  // used by this dialog, and a new request is audited each time they are shown.
  const reveal = useMutation({
    gcTime: 0,
    mutationFn: () => apiFetch<DisclosureHistory>(`${base}/disclosures?${new URLSearchParams({ person: id, page: String(page), values: '1' })}`),
    onSuccess: () => {
      setRevealed(true)
      requestAnimationFrame(() => dialog.current?.scrollTo({ top: 0 }))
    },
  })
  const revokePath = `/api/admin/users/${encodeURIComponent(id)}/app-sessions/revoke`
  const revoke = useMutation({
    mutationFn: async (target: { clientId: string; consent: boolean } | { grants: string[] }) => {
      if ('grants' in target) {
        for (const grant of target.grants) await apiFetch(`/api/admin/access-requests/${encodeURIComponent(grant)}/revoke`, { method: 'POST' })
        return 'grants'
      }
      await apiFetch(revokePath, { method: 'POST', body: JSON.stringify({ clientId: target.clientId, forgetConsent: target.consent }) })
      return target.consent ? 'consent' : 'session'
    },
    onSuccess: (kind) => {
      setEnding(null)
      toast.success(kind === 'grants' ? '기간제 접근을 회수했어요.' : kind === 'consent' ? '앱 접근을 끝내고 동의를 지웠어요.' : '앱 로그인 상태를 끝냈어요.')
    },
    onError: () => toast.error('앱 접근을 끝내는 중에 문제가 생겼어요.'),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['admin', 'application-usage', slug] }),
  })
  const person = usage.data?.people[0]
  const events = usage.data?.events ?? []
  const clientId = usage.data?.clientId
  const data = revealed ? reveal.data : disclosures.data
  const hasConsent = !!person?.access.consent
  const canEndSession = clientId && (person?.access.token || hasConsent) && can('POST', revokePath)
  const grants = person?.grantIds ?? []
  const canRevokeGrants = grants.length > 0 && can('POST', `/api/admin/access-requests/${grants[0]}/revoke`)
  const endButtons = canEndSession || canRevokeGrants ? <div className="flex flex-wrap gap-2">
    {canEndSession ? <Button variant="outline" size="sm" onClick={() => setEnding('session')}>{hasConsent ? '앱 접근 끝내기' : '앱에서 로그아웃'}</Button> : null}
    {canRevokeGrants ? <Button variant="outline" size="sm" onClick={() => setEnding('grants')}>기간제 접근 회수</Button> : null}
  </div> : undefined
  const changePage = (next: number) => { setPage(next); setRevealed(false); reveal.reset() }

  return (
    <Dialog open onOpenChange={(open) => { if (!open) { reveal.reset(); onClose() } }}>
      <DialogContent ref={dialog} className="min-w-0 shadow-none [overflow-anchor:none] sm:max-w-2xl">
        <DialogHeader className="mb-0 border-b pb-3 after:hidden">
          <DialogTitle className="wrap-anywhere">{person?.name || person?.email || '앱 사용 기록'}</DialogTitle>
          <DialogDescription className="wrap-anywhere">
            {[person?.name ? person.email : null, person?.firstAt ? `첫 사용 ${formatDateTime(person.firstAt)}` : '사용자별 활동과 앱에 전달한 정보예요.'].filter(Boolean).join(' · ')}
          </DialogDescription>
        </DialogHeader>
        <div className="min-w-0 space-y-5">
          <UsageSection title="앱에 넘긴 정보" action={visibility.values && disclosures.data?.records.length ? (
            <Button variant="outline" size="sm" disabled={reveal.isPending} onClick={() => {
              if (revealed) { reveal.reset(); setRevealed(false) } else reveal.mutate()
            }}>{revealed ? '전달한 값 가리기' : '전달한 값 보기'}</Button>
          ) : undefined}>
            {reveal.error ? <p className="text-sm text-danger-text">전달한 값을 불러오지 못했어요.</p> : null}
            {disclosures.isPending ? <Skeleton className="h-12 w-full" /> : disclosures.error ? (
              <p className="text-sm text-danger-text">전달한 정보를 불러오지 못했어요.</p>
            ) : data?.records.length ? (
              <ul className="divide-y border-y">
                {data.records.map((record, index) => (
                  <li key={`${record.channel}-${record.firstAt}-${index}`} className="space-y-1.5 py-2.5">
                    <p className="text-sm font-medium">{channelLabel(record.channel)}</p>
                    <p className="text-xs text-ink-2">처음 {formatWhen(record.firstAt)} · 마지막 {formatWhen(record.lastAt)}</p>
                    <p className="text-xs text-ink-3">기록 {record.count.toLocaleString('ko-KR')}회 · 같은 정보는 한 시간에 한 번 기록해요</p>
                    <dl className="grid gap-1 text-sm">
                      {record.fields.map((field) => <div key={field.name} className="flex min-w-0 flex-wrap items-baseline gap-x-2 wrap-anywhere">
                        <dt>{field.label} <code className="text-xs text-ink-3">{field.name}</code></dt>
                        {field.value !== undefined ? <dd className="min-w-0 wrap-anywhere text-ink-2">{valueText(field.value)}</dd> : null}
                      </div>)}
                    </dl>
                    {record.valuesUnavailable ? <p className="text-xs text-danger-text">저장된 값을 열 수 없어요.</p> : null}
                  </li>
                ))}
              </ul>
            ) : <RecordingEmpty>이 사용자에 대해 앱으로 보낸 항목이 여기에 표시돼요.</RecordingEmpty>}
            {page > 1 || data?.hasMore ? <div className="flex justify-end gap-2">
              <Button variant="outline" size="sm" onClick={() => changePage(page - 1)} disabled={page <= 1 || reveal.isPending}>이전</Button>
              <Button variant="outline" size="sm" onClick={() => changePage(page + 1)} disabled={!data?.hasMore || reveal.isPending}>다음</Button>
            </div> : null}
          </UsageSection>

          <UsageSection title="열려 있는 접근" action={endButtons}>
            {usage.isPending ? <Skeleton className="h-8 w-full" /> : person && Object.keys(person.access).length ? (
              <p className="text-sm text-ink-2">{[
                person.access.token ? `유효한 토큰 ${person.access.token}개` : null,
                person.access.consent ? '정보 전달 동의' : null,
                person.access.grant ? `기간제 접근 허용 ${person.access.grant}건` : null,
                person.access.session ? `SAML 세션 ${person.access.session}개` : null,
              ].filter(Boolean).join(' · ')}</p>
            ) : <p className="text-sm text-ink-3">WorkPass에서 확인할 수 있는 접근이 없어요.</p>}
          </UsageSection>

          <UsageSection title="최근 활동">
            {usage.isPending ? <Skeleton className="h-12 w-full" /> : usage.error ? (
              <p className="text-sm text-danger-text">최근 활동을 불러오지 못했어요.</p>
            ) : <EventList events={events} />}
          </UsageSection>
        </div>
      </DialogContent>
      {ending ? <ConfirmDialog open title={ending === 'grants' ? '기간제 접근을 회수할까요?' : hasConsent ? '앱 접근을 끝낼까요?' : '앱에서 로그아웃할까요?'}
        description={ending === 'grants' ? '이 사용자에게 승인된 기간제 접근을 끝내요.' : hasConsent
          ? '앱의 로그인 상태와 저장된 동의가 없어져요. 다음에 앱을 이용할 때 다시 승인해야 해요.'
          : '이 사용자가 앱에 로그인해 둔 상태가 끝나요. 다음에 앱을 열 때 다시 로그인해야 해요.'}
        confirmLabel={ending === 'grants' ? '회수' : hasConsent ? '접근 끝내기' : '로그아웃'} pending={revoke.isPending}
        onConfirm={() => { if (ending === 'grants') revoke.mutate({ grants }); else if (clientId) revoke.mutate({ clientId, consent: hasConsent }) }}
        onCancel={() => setEnding(null)} /> : null}
    </Dialog>
  )
}

function valueText(value: unknown): string {
  if (typeof value === 'string') return value || '(빈 값)'
  if (typeof value === 'boolean') return value ? '예' : '아니요'
  if (value === null) return '없음'
  if (Array.isArray(value) && value.every((entry) => typeof entry === 'string')) return value.join(', ') || '(비어 있어요)'
  return JSON.stringify(value)
}
