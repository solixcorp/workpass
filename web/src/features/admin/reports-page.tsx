import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import { serverText, useUrlValue } from './people-data'
import { ReportViewDialog, type Report } from './report-view-dialog'

/** What people reported as not theirs, newest first. */
export function ReportsPage() {
  const queryClient = useQueryClient()
  const [chosen, setStatus] = useUrlValue('status')
  const status = chosen === 'closed' ? 'closed' : 'open'
  // In the address, so that the notification about a report opens it.
  const [viewed, setViewed] = useUrlValue('report')
  const query = useQuery({
    queryKey: ['admin', 'reports', status],
    queryFn: () => apiFetch<{ reports: Report[] }>(`/api/admin/suspicious-reports?status=${status}`),
  })
  const close = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/suspicious-reports/${id}/close`, { method: 'POST', body: '{}' }),
    onSuccess: async () => {
      toast.success('처리 완료로 바꿨어요. 신고한 사용자에게 알렸어요.')
      setViewed(undefined)
      await queryClient.invalidateQueries({ queryKey: ['admin', 'reports'] })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '처리하지 못했어요.')),
  })

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="의심 활동 신고"
        description="사용자가 내가 한 것이 아니라고 알린 로그인과 활동이에요. 계정 확인이 끝나면 처리 완료로 바꾸세요."
      />
      <div className="flex flex-col gap-4">
        <Tabs value={status} onValueChange={(value) => setStatus(value === 'closed' ? 'closed' : undefined)}>
          <TabsList>
            <TabsTrigger value="open">처리 전</TabsTrigger>
            <TabsTrigger value="closed">처리 완료</TabsTrigger>
          </TabsList>
        </Tabs>
        {query.error ? (
          <Alert variant="destructive">
            <AlertDescription>신고를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : query.isPending ? (
          <Skeleton className="h-40 w-full rounded-lg" />
        ) : query.data.reports.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{status === 'open' ? '처리할 신고가 없어요' : '처리한 신고가 없어요'}</EmptyTitle>
              <EmptyDescription>
                {status === 'open' ? '사용자가 최근 보안 활동에서 의심스러운 활동을 신고하면 여기에 나타나요.' : '처리 완료로 바꾼 신고가 여기에 남아요.'}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>사용자</TableHead>
                <TableHead className="max-md:hidden">내용</TableHead>
                <TableHead className="max-md:hidden">신고</TableHead>
                {status === 'closed' ? <TableHead className="max-md:hidden">처리</TableHead> : null}
                <TableHead className="w-px max-md:hidden">
                  <span className="sr-only">작업</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {query.data.reports.map((report) => {
                const who = report.name ?? '삭제된 사용자'
                const actions = (
                  <>
                    <Button variant="ghost" size="sm" className="max-md:h-10" aria-label={`${who} 신고 자세히 보기`} onClick={() => setViewed(report.id)}>
                      자세히 보기
                    </Button>
                    {report.status === 'open' ? (
                      <Button variant="outline" size="sm" className="max-md:h-10" aria-label={`${who} 신고 처리 완료`} disabled={close.isPending} onClick={() => close.mutate(report.id)}>
                        처리 완료
                      </Button>
                    ) : null}
                  </>
                )
                // The cells are centred on one line: the name's two lines, the words, the times and the buttons.
                return (
                  <TableRow key={report.id}>
                    <TableCell className="min-w-44 whitespace-normal max-md:w-full max-md:py-3">
                      <Link to="/admin/users/$id" params={{ id: report.userId }} className="flex flex-col underline-offset-4 hover:underline">
                        <span className="font-medium text-ink">{who}</span>
                        <span className="text-xs break-all text-ink-3 md:break-normal">{report.email}</span>
                      </Link>
                      {/* A phone has one column: what was reported, when, and the buttons sit under the name. */}
                      <div className="mt-1.5 flex flex-col gap-1 md:hidden">
                        <span className="break-words text-ink-2">{report.summary}</span>
                        <span className="text-xs text-ink-3 tabular-nums">
                          {formatWhen(report.createdAt)} 신고{report.status === 'closed' && report.handledAt ? ` · ${formatWhen(report.handledAt)} 처리` : ''}
                        </span>
                        <div className="mt-1 flex flex-wrap items-center justify-end gap-2">{actions}</div>
                      </div>
                    </TableCell>
                    <TableCell className="w-full break-words whitespace-normal max-md:hidden">
                      <button type="button" className="text-left text-ink-2 underline-offset-4 outline-none hover:text-ink hover:underline focus-visible:shadow-(--ring)" onClick={() => setViewed(report.id)}>
                        {report.summary}
                      </button>
                    </TableCell>
                    <TableCell className="pr-6 text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(report.createdAt)}>
                      {formatWhen(report.createdAt)}
                    </TableCell>
                    {status === 'closed' ? (
                      <TableCell className="pr-6 text-ink-2 tabular-nums max-md:hidden" title={report.handledAt ? formatDateTime(report.handledAt) : undefined}>
                        {report.handledAt ? formatWhen(report.handledAt) : '—'}
                      </TableCell>
                    ) : null}
                    <TableCell className="w-px max-md:hidden">
                      <div className="flex items-center justify-end gap-2">{actions}</div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </div>
      <ReportViewDialog id={viewed ?? null} closing={close.isPending} onClose={() => setViewed(undefined)} onHandle={(id) => close.mutate(id)} />
    </div>
  )
}
