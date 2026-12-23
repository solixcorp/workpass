import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Paginator } from '@/components/paginator'
import { PickAllHead, PickRow, usePrunePicks, useSelectAllOf } from '@/components/pick'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ListState } from '@/features/integrations/hub-parts'
import { apiFetch } from '@/lib/api'
import { formatDuration, STATUS_LABELS, subjectLabel } from '@/lib/access-requests'
import { formatDateTime } from '@/lib/format'
import { koreanText } from '@/lib/governance'
import { clearPicks } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { BindingsSection, RulesSection } from './access-request-rules'
import { AccessRequestsBulkBar } from './access-requests-bulk-bar'
import { bindingsKey, rulesKey, useBindings, usePeople, useRules, useSubjectNames } from './governance-data'
import { IgaCampaignsSection, IgaWorkflowsSection } from './iga-governance-section'

export type AdminRequest = {
  id: string
  subject: string
  userId: string
  status: keyof typeof STATUS_LABELS
  justification: string
  requestedExpirySeconds: number
  grantedExpiresAt: string | null
  createdAt: string
  decisionNote: string | null
}

/** Only an approval still in force can be taken back. The server may not have closed one that just ran out. */
const inForce = (request: AdminRequest) => request.status === 'approved' && (!request.grantedExpiresAt || request.grantedExpiresAt > new Date().toISOString())

const requestsKey = ['admin', 'access-requests'] as const

export function AccessRequestsAdminPage() {
  const { can } = useAdminAccess()
  // The auditor and the helpdesk read the requests; the rules, approval lines and reviews are the full administrator's.
  const manages = can('GET', '/api/admin/access-request-rules')
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="접근 요청 관리"
        description={manages ? '들어온 요청을 살펴보고, 누가 승인할지 정하고, 이미 준 권한을 다시 검토해요.' : '누가 어떤 앱의 접근을 요청했고 어떻게 처리됐는지 볼 수 있어요.'}
      />
      {manages ? (
        <Tabs defaultValue="requests" className="gap-6" onValueChange={clearPicks}>
          <div className="overflow-x-auto">
            <TabsList aria-label="접근 요청 관리" className="max-w-none whitespace-nowrap">
              <TabsTrigger value="requests">요청</TabsTrigger>
              <TabsTrigger value="rules">검토 규칙</TabsTrigger>
              <TabsTrigger value="workflows">결재선</TabsTrigger>
              <TabsTrigger value="reviews">권한 검토</TabsTrigger>
            </TabsList>
          </div>
          <TabsContent value="requests">
            <RequestsSection />
          </TabsContent>
          <TabsContent value="rules">
            <RulesTab />
          </TabsContent>
          <TabsContent value="workflows">
            <IgaWorkflowsSection />
          </TabsContent>
          <TabsContent value="reviews">
            <IgaCampaignsSection />
          </TabsContent>
        </Tabs>
      ) : (
        <RequestsSection />
      )}
    </div>
  )
}

function RulesTab() {
  const queryClient = useQueryClient()
  const rules = useRules()
  const bindings = useBindings()
  const nameOf = useSubjectNames()
  // Two pickable lists, each on its own.
  const lists = [(rules.data ?? []).map((rule) => rule.id), (bindings.data ?? []).map((binding) => binding.id)]
  useSelectAllOf(lists)
  usePrunePicks(!rules.isPending && !bindings.isPending ? lists.flat() : undefined)
  return (
    <div className="flex flex-col gap-8">
      <RulesSection />
      <BindingsSection />
      <AccessRequestsBulkBar
        rules={rules.data ?? []}
        bindings={bindings.data ?? []}
        appName={(subject) => nameOf(subject) ?? subjectLabel(subject, null)}
        refresh={{
          rules: () => queryClient.invalidateQueries({ queryKey: rulesKey }),
          bindings: () => Promise.all([queryClient.invalidateQueries({ queryKey: bindingsKey }), queryClient.invalidateQueries({ queryKey: requestsKey })]),
        }}
      />
    </div>
  )
}

const FILTERS = ['pending', 'approved', 'denied', 'revoked', 'cancelled', 'lapsed'] as const

function RequestsSection() {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  const revokes = can('POST', '/api/admin/access-requests/id/revoke')
  const query = useQuery({
    queryKey: requestsKey,
    queryFn: async () => (await apiFetch<{ requests: AdminRequest[] }>('/api/admin/access-requests')).requests,
  })
  const [status, setStatus] = useState<'all' | (typeof FILTERS)[number]>('all')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)

  const all = query.data ?? []
  const matching = status === 'all' ? all : all.filter((request) => request.status === status)
  const shown = matching.slice((page - 1) * pageSize, page * pageSize)
  const person = usePeople(shown.map((request) => request.userId))
  const nameOf = useSubjectNames()
  const appName = (request: AdminRequest) => nameOf(request.subject) ?? subjectLabel(request.subject, null)

  const revocable = (request: AdminRequest) => revokes && inForce(request)
  const ids = shown.filter(revocable).map((request) => request.id)
  useSelectAllOf([ids])
  usePrunePicks(query.data ? ids : undefined)

  const refresh = () => queryClient.invalidateQueries({ queryKey: requestsKey })
  const revoke = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/access-requests/${id}/revoke`, { method: 'POST', body: '{}' }),
    onSuccess: () => toast.success('접근을 회수했어요.'),
    onError: (cause: unknown) => toast.error(koreanText(cause, '회수하지 못했어요. 이미 끝난 접근일 수 있어요.')),
    onSettled: refresh,
  })

  return (
    <section className="flex flex-col gap-4">
      {all.length ? (
        <Select
          value={status}
          onValueChange={(value) => {
            setStatus(value as typeof status)
            setPage(1)
          }}
        >
          <SelectTrigger aria-label="상태로 거르기" className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">모든 상태</SelectItem>
              {FILTERS.map((entry) => (
                <SelectItem key={entry} value={entry}>
                  {STATUS_LABELS[entry]}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      ) : null}
      <ListState
        query={query}
        failed="요청 목록을 불러오지 못했어요."
        empty={matching.length === 0}
        emptyTitle={all.length ? '이 상태의 요청이 없어요' : '아직 요청이 없어요'}
        emptyDescription={all.length ? '다른 상태를 골라 보세요.' : '사용자가 앱의 접근을 요청하면 여기에 나타나요.'}
      >
        <Table>
          <TableHeader>
            <TableRow>
              {revokes ? <PickAllHead ids={ids} label="회수할 수 있는 요청 모두 선택" /> : null}
              <TableHead>요청한 사람</TableHead>
              <TableHead>앱</TableHead>
              <TableHead>사유</TableHead>
              <TableHead>상태</TableHead>
              <TableHead>요청일</TableHead>
              {revokes ? <TableHead className="w-20" /> : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((request) => {
              const who = person(request.userId)
              const cells = (
                <>
                  <TableCell>
                    <div className="flex flex-col">
                      <span className="font-medium text-ink">{who.name}</span>
                      {who.email ? <span className="text-xs text-ink-3">{who.email}</span> : null}
                    </div>
                  </TableCell>
                  <TableCell className="font-medium">{appName(request)}</TableCell>
                  <TableCell className="max-w-xs min-w-48 whitespace-normal text-ink-2">
                    <span className="line-clamp-3">{request.justification}</span>
                    {request.decisionNote ? <span className="mt-0.5 line-clamp-2 text-xs text-ink-3">검토 메모: {request.decisionNote}</span> : null}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-col items-start gap-1">
                      <Badge variant={request.status === 'approved' ? 'success' : request.status === 'pending' ? 'info' : 'secondary'}>{STATUS_LABELS[request.status]}</Badge>
                      {request.status === 'approved' && request.grantedExpiresAt ? (
                        <span className="text-xs whitespace-nowrap text-ink-3 tabular-nums">{formatDateTime(request.grantedExpiresAt)}까지</span>
                      ) : request.status === 'pending' ? (
                        <span className="text-xs whitespace-nowrap text-ink-3">{formatDuration(request.requestedExpirySeconds)} 요청</span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-ink-2 tabular-nums">{formatDateTime(request.createdAt)}</TableCell>
                  {revokes ? (
                    <TableCell>
                      {revocable(request) ? (
                        <ConfirmAction
                          title="승인한 접근을 회수할까요?"
                          description="이 사용자는 바로 앱을 열 수 없게 돼요. 이미 앱에서 열어 둔 세션은 앱이 확인할 때까지 남을 수 있어요."
                          details={[
                            { label: '사용자', value: who.name },
                            { label: '앱', value: appName(request) },
                          ]}
                          confirmLabel="회수"
                          onConfirm={() => revoke.mutate(request.id)}
                        >
                          <Button variant="destructive-ghost" size="sm" disabled={revoke.isPending}>
                            회수
                          </Button>
                        </ConfirmAction>
                      ) : null}
                    </TableCell>
                  ) : null}
                </>
              )
              // Only what can be revoked is picked.
              return revocable(request) ? (
                <PickRow key={request.id} id={request.id} label={`${who.name}, ${appName(request)} 요청`}>
                  {cells}
                </PickRow>
              ) : (
                <TableRow key={request.id}>
                  {revokes ? <TableCell className="w-10 pr-0" /> : null}
                  {cells}
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
        {matching.length > 25 ? (
          <Paginator
            page={page}
            pageSize={pageSize}
            total={matching.length}
            onPage={setPage}
            onPageSize={(size) => {
              setPageSize(size)
              setPage(1)
            }}
          />
        ) : null}
        {all.length >= 500 ? <p className="text-[13px] text-ink-2">최근 요청 500건까지 보여 줘요.</p> : null}
      </ListState>
      {revokes ? (
        <AccessRequestsBulkBar
          requests={shown.filter(revocable)}
          appName={(subject) => nameOf(subject) ?? subjectLabel(subject, null)}
          personName={(id) => person(id).name}
          refresh={{ requests: refresh }}
        />
      ) : null}
    </section>
  )
}
