import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Paginator } from '@/components/paginator'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ListState, SectionHeading } from './hub-parts'
import { ServerFeatures } from './server-features'
import { ResolveDialog } from './resolve-dialog'
import type { Paged, ScimOperation } from './types'

const STATUS: Record<ScimOperation['status'], { label: string; variant: BadgeVariant }> = {
  succeeded: { label: '성공', variant: 'success' },
  failed: { label: '실패', variant: 'destructive' },
  pending: { label: '대기', variant: 'info' },
  in_progress: { label: '진행 중', variant: 'info' },
  outcome_unknown: { label: '결과 불명', variant: 'warning' },
}
const OPERATIONS = { create: '생성', update: '수정', deactivate: '비활성화' } as const

/** What was sent to the external system for which user, and how it went. */
export function ProvisioningTab() {
  const [status, setStatus] = useState('all')
  const [application, setApplication] = useState('all')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const [resolving, setResolving] = useState<ScimOperation | null>(null)
  const query = useQuery({
    queryKey: ['admin', 'integrations', 'scim', status, application, page, pageSize],
    queryFn: () => {
      const search = new URLSearchParams({ page: String(page), limit: String(pageSize) })
      if (status !== 'all') search.set('status', status)
      if (application !== 'all') search.set('applicationSlug', application)
      return apiFetch<Paged<'operations', ScimOperation>>(`/api/admin/scim-operations?${search}`)
    },
    placeholderData: keepPreviousData,
  })
  const applications = useQuery({
    queryKey: ['admin', 'integrations', 'applications'],
    queryFn: async () => (await apiFetch<{ applications: Array<{ slug: string; name: string }> }>('/api/admin/applications')).applications,
  })
  const filtered = status !== 'all' || application !== 'all'

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        page
        title="계정 전달 (SCIM)"
        description={`사용자 변경을 앱에 보낸 기록이에요. 보낼 앱은 앱 화면의 ‘계정 자동 생성’에서 정해요.${
          query.data?.operations.some((operation) => operation.status === 'outcome_unknown') ? ' ‘결과 불명’은 응답을 못 받은 것이니 그 앱에서 확인한 뒤 ‘확인했음’을 누르세요.' : ''
        }`}
      />
      <ServerFeatures tab="provisioning" />
      {/* Nothing to narrow down until something was sent. */}
      <div className={!filtered && query.data?.total === 0 ? 'hidden' : 'flex flex-wrap items-center gap-2'}>
        <Select
          value={application}
          onValueChange={(value) => {
            setApplication(value)
            setPage(1)
          }}
        >
          <SelectTrigger aria-label="앱" className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">모든 앱</SelectItem>
              {applications.data?.map((app) => (
                <SelectItem key={app.slug} value={app.slug}>
                  {app.name}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
        <Select
          value={status}
          onValueChange={(value) => {
            setStatus(value)
            setPage(1)
          }}
        >
          <SelectTrigger aria-label="결과" className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">모든 결과</SelectItem>
              {(Object.keys(STATUS) as Array<ScimOperation['status']>).map((key) => (
                <SelectItem key={key} value={key}>
                  {STATUS[key].label}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      </div>
      <ListState
        query={query}
        failed="기록을 불러오지 못했어요."
        empty={query.data?.operations.length === 0}
        emptyTitle={filtered ? '맞는 기록이 없어요' : '보낸 기록이 없어요'}
        emptyDescription={filtered ? '앱이나 결과를 바꿔 보세요.' : '앱의 계정 자동 생성을 켜면 사용자 변경이 여기에 남아요.'}
      >
        <Table className={query.isPlaceholderData ? 'opacity-60' : undefined}>
          <TableHeader>
            <TableRow>
              <TableHead>사용자</TableHead>
              <TableHead>보낸 곳</TableHead>
              <TableHead>작업</TableHead>
              <TableHead>결과</TableHead>
              <TableHead>시각</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {query.data?.operations.map((operation) => (
              <TableRow key={operation.id}>
                <TableCell>
                  <div className="flex flex-col">
                    <span className="font-medium text-ink">{operation.user_name ?? '삭제된 사용자'}</span>
                    <span className="text-xs text-ink-3">{operation.user_email ?? operation.user_id}</span>
                  </div>
                </TableCell>
                <TableCell className="text-ink-2">{operation.applicationName ?? (operation.target_id.startsWith('app:') ? '삭제된 앱' : '공통 대상')}</TableCell>
                <TableCell>{OPERATIONS[operation.operation]}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-1.5">
                    <Badge variant={STATUS[operation.status].variant}>{STATUS[operation.status].label}</Badge>
                    {operation.remote_status ? <span className="text-xs text-ink-3 tabular-nums">HTTP {operation.remote_status}</span> : null}
                  </div>
                </TableCell>
                <TableCell className="text-ink-2 tabular-nums">{formatDateTime(operation.updated_at)}</TableCell>
                <TableCell className="max-w-56 text-right whitespace-normal">
                  {operation.status === 'outcome_unknown' ? (
                    <Button variant="outline" size="sm" onClick={() => setResolving(operation)}>
                      확인했음
                    </Button>
                  ) : operation.resolved_at ? (
                    <span className="text-xs break-words text-ink-3">
                      {operation.resolved_by_name ?? '관리자'} 확인{operation.resolution_note ? `: ${operation.resolution_note}` : ''}
                    </span>
                  ) : null}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <Paginator
          page={page}
          pageSize={pageSize}
          total={query.data?.total ?? 0}
          onPage={setPage}
          onPageSize={(size) => {
            setPageSize(size)
            setPage(1)
          }}
        />
      </ListState>
      {resolving ? <ResolveDialog key={resolving.id} operation={resolving} onClose={() => setResolving(null)} /> : null}
    </section>
  )
}
