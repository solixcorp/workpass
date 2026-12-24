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
import { Day } from './list-parts'
import { serverText, useUrlValue } from './people-data'

type Report = { id: string; userId: string; name: string | null; email: string | null; summary: string; createdAt: string; status: 'open' | 'closed'; handledAt: string | null }

/** What people reported as not theirs, newest first. */
export function ReportsPage() {
  const queryClient = useQueryClient()
  const [chosen, setStatus] = useUrlValue('status')
  const status = chosen === 'closed' ? 'closed' : 'open'
  const query = useQuery({
    queryKey: ['admin', 'reports', status],
    queryFn: () => apiFetch<{ reports: Report[] }>(`/api/admin/suspicious-reports?status=${status}`),
  })
  const close = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/suspicious-reports/${id}/close`, { method: 'POST', body: '{}' }),
    onSuccess: async () => {
      toast.success('확인했어요. 신고한 사용자에게 알렸어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'reports'] })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '처리하지 못했어요.')),
  })

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="의심스러운 활동 신고"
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
                {status === 'open' ? '사용자가 최근 활동에서 의심스러운 활동을 신고하면 여기에 나타나요.' : '처리 완료로 바꾼 신고가 여기에 남아요.'}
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
                <TableHead className="w-px">
                  <span className="sr-only">처리</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {query.data.reports.map((report) => {
                const who = report.name ?? '삭제된 사용자'
                return (
                  <TableRow key={report.id}>
                    <TableCell className="min-w-44 align-top whitespace-normal max-md:w-full">
                      <Link to="/admin/users/$id" params={{ id: report.userId }} className="flex flex-col underline-offset-4 hover:underline">
                        <span className="font-medium text-ink">{who}</span>
                        <span className="text-xs break-all text-ink-3 md:break-normal">{report.email}</span>
                      </Link>
                      {/* On a phone what was reported sits under the name. */}
                      <div className="mt-1.5 flex flex-col gap-1 md:hidden">
                        <span className="break-words text-ink-2">{report.summary}</span>
                        <Day value={report.createdAt} className="text-xs text-ink-3" />
                      </div>
                    </TableCell>
                    <TableCell className="w-full align-top break-words whitespace-normal text-ink-2 max-md:hidden">{report.summary}</TableCell>
                    <TableCell className="align-top whitespace-nowrap text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(report.createdAt)}>
                      {formatWhen(report.createdAt)}
                    </TableCell>
                    <TableCell className="w-px align-top">
                      <div className="flex flex-col items-end gap-1 md:flex-row md:justify-end md:gap-2">
                        {/* What the account did around then is where a report is checked. */}
                        <Button asChild variant="ghost" size="sm" className="max-md:h-10">
                          <Link to="/admin/users/$id" params={{ id: report.userId }} search={{ tab: 'logs' } as never} aria-label={`${who} 활동 기록`}>
                            활동 기록
                          </Link>
                        </Button>
                        {report.status === 'open' ? (
                          <Button variant="outline" size="sm" className="max-md:h-10" aria-label={`${who} 신고 처리 완료`} disabled={close.isPending} onClick={() => close.mutate(report.id)}>
                            처리 완료
                          </Button>
                        ) : report.handledAt ? (
                          <span className="px-2 text-xs whitespace-nowrap text-ink-3" title={formatDateTime(report.handledAt)}>
                            {formatWhen(report.handledAt)} 처리
                          </span>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </div>
    </div>
  )
}
