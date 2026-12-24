import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Paginator } from '@/components/paginator'
import { PickAllHead, PickRow, usePrunePicks, useSelectAllOf } from '@/components/pick'
import { Alert, AlertAction, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ListState } from '@/features/integrations/hub-parts'
import { apiFetch } from '@/lib/api'
import { formatDuration, STATUS_LABELS, subjectLabel } from '@/lib/access-requests'
import { formatDateTime, formatWhen } from '@/lib/format'
import { koreanText } from '@/lib/governance'
import { clearPicks } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { BindingsSection, RulesSection } from './access-request-rules'
import { AccessRequestsBulkBar } from './access-requests-bulk-bar'
import { bindingsKey, rulesKey, useBindings, useRules, useSubjectNames } from './governance-data'
import { IgaCampaignsSection, IgaWorkflowsSection } from './iga-governance-section'
import { waitingFirst } from './list-logic'
import { Day } from './list-parts'
import { useUrlValue } from './people-data'

export type AdminRequest = {
  id: string
  subject: string
  userId: string
  /** Null once the account is gone. */
  userName: string | null
  userEmail: string | null
  status: keyof typeof STATUS_LABELS
  justification: string
  requestedExpirySeconds: number
  grantedExpiresAt: string | null
  createdAt: string
  decisionNote: string | null
}

/** Only an approval still in force can be taken back. The server may not have closed one that just ran out. */
const inForce = (request: AdminRequest) => request.status === 'approved' && (!request.grantedExpiresAt || request.grantedExpiresAt > new Date().toISOString())

/** Who asked; the list carries the name, so nothing is looked up. */
const requesterOf = (request: Pick<AdminRequest, 'userName' | 'userEmail'>) => ({ name: request.userName ?? '삭제된 사용자', email: request.userEmail })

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
      <MyReviews />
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

/** Approving and refusing happens on the person's own request page; this is the way there. */
function MyReviews() {
  const reviews = useQuery({
    queryKey: ['access', 'reviews'],
    queryFn: async () => (await apiFetch<{ pending: unknown[] }>('/api/access-requests/reviews')).pending,
  })
  const count = reviews.data?.length ?? 0
  if (!count) return null
  return (
    <Alert>
      <AlertDescription>내가 승인하거나 거절할 요청이 {count}건 있어요.</AlertDescription>
      <AlertAction>
        <Button asChild size="sm">
          <Link to="/requests">검토하러 가기</Link>
        </Button>
      </AlertAction>
    </Alert>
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
  const [chosen, setStatus] = useUrlValue('status')
  const status = FILTERS.find((entry) => entry === chosen) ?? 'all'
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)

  const all = waitingFirst(query.data ?? [])
  const waiting = all.filter((request) => request.status === 'pending').length
  const matching = status === 'all' ? all : all.filter((request) => request.status === status)
  const shown = matching.slice((page - 1) * pageSize, page * pageSize)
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
            setStatus(value === 'all' ? undefined : value)
            setPage(1)
          }}
        >
          <SelectTrigger aria-label="상태로 거르기" className="w-48">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">모든 상태</SelectItem>
              {FILTERS.map((entry) => (
                <SelectItem key={entry} value={entry}>
                  {STATUS_LABELS[entry]}
                  {entry === 'pending' && waiting ? ` ${waiting}건` : ''}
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
              <TableHead className="max-xl:hidden">앱</TableHead>
              <TableHead className="max-xl:hidden">사유</TableHead>
              <TableHead className="max-sm:hidden">상태</TableHead>
              <TableHead className="max-xl:hidden">요청일</TableHead>
              {revokes ? (
                <TableHead className="w-px">
                  <span className="sr-only">회수</span>
                </TableHead>
              ) : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((request) => {
              const who = requesterOf(request)
              const state = (
                <div className="flex flex-col items-start gap-1">
                  <Badge variant={request.status === 'approved' ? 'success' : request.status === 'pending' ? 'info' : 'secondary'}>{STATUS_LABELS[request.status]}</Badge>
                  {request.status === 'approved' && request.grantedExpiresAt ? (
                    <span className="text-xs whitespace-nowrap text-ink-3 tabular-nums" title={formatDateTime(request.grantedExpiresAt)}>
                      {formatWhen(request.grantedExpiresAt)}까지
                    </span>
                  ) : request.status === 'pending' ? (
                    <span className="text-xs whitespace-nowrap text-ink-3">{formatDuration(request.requestedExpirySeconds)} 요청</span>
                  ) : null}
                </div>
              )
              const reason = (
                <>
                  <span className="break-words">{request.justification}</span>
                  {request.decisionNote ? <span className="mt-0.5 block text-xs text-ink-3">검토 메모: {request.decisionNote}</span> : null}
                </>
              )
              const cells = (
                <>
                  {/* Narrow screens have no room for columns: who, which app and why stack under the name. */}
                  <TableCell className="min-w-40 align-top whitespace-normal max-xl:w-full">
                    <div className="flex flex-col">
                      <span className="font-medium text-ink">{who.name}</span>
                      {who.email ? <span className="text-xs break-all text-ink-3 xl:break-normal">{who.email}</span> : null}
                    </div>
                    <div className="mt-1.5 flex flex-col gap-1 xl:hidden">
                      <span className="font-medium text-ink">{appName(request)}</span>
                      <span className="text-ink-2">{reason}</span>
                      <Day value={request.createdAt} className="text-xs text-ink-3" />
                      <div className="sm:hidden">{state}</div>
                    </div>
                  </TableCell>
                  <TableCell className="align-top font-medium max-xl:hidden">{appName(request)}</TableCell>
                  <TableCell className="w-full min-w-56 align-top whitespace-normal text-ink-2 max-xl:hidden">{reason}</TableCell>
                  <TableCell className="align-top max-sm:hidden">{state}</TableCell>
                  <TableCell className="align-top text-ink-2 max-xl:hidden">
                    <Day value={request.createdAt} />
                  </TableCell>
                  {revokes ? (
                    <TableCell className="w-px align-top">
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
                          <Button variant="destructive-ghost" size="sm" className="max-md:h-10" disabled={revoke.isPending}>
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
                  {revokes ? <TableCell data-pick-cell="" className="w-10 pr-0" /> : null}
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
          personName={(id) => requesterOf(shown.find((request) => request.userId === id) ?? { userName: null, userEmail: null }).name}
          refresh={{ requests: refresh }}
        />
      ) : null}
    </section>
  )
}
