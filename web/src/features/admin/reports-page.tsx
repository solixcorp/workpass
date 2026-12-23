import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

type Report = { id: string; userId: string; name: string | null; email: string | null; summary: string; createdAt: string; status: 'open' | 'closed'; handledAt: string | null }

/** What people reported as not theirs, newest first. */
export function ReportsPage() {
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<'open' | 'closed'>('open')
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
    onError: () => toast.error('처리하지 못했어요.'),
  })

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="의심스러운 활동 신고"
        description="사용자가 내가 한 것이 아니라고 알린 로그인과 활동이에요. 계정 확인이 끝나면 처리 완료로 바꾸세요."
      />
      <div className="flex flex-col gap-4">
        <Tabs value={status} onValueChange={(value) => setStatus(value as typeof status)}>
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
          <p className="py-8 text-center text-sm text-ink-2">{status === 'open' ? '처리할 신고가 없어요.' : '처리한 신고가 없어요.'}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>사용자</TableHead>
                <TableHead>내용</TableHead>
                <TableHead>신고 시각</TableHead>
                <TableHead className="w-28" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {query.data.reports.map((report) => (
                <TableRow key={report.id}>
                  <TableCell>
                    <Link to="/admin/users/$id" params={{ id: report.userId }} className="flex flex-col underline-offset-4 hover:underline">
                      <span className="font-medium text-ink">{report.name ?? '삭제된 사용자'}</span>
                      <span className="text-xs text-ink-3">{report.email}</span>
                    </Link>
                  </TableCell>
                  <TableCell className="max-w-md whitespace-normal text-ink-2">{report.summary}</TableCell>
                  <TableCell className="whitespace-nowrap text-ink-2 tabular-nums">{formatDateTime(report.createdAt)}</TableCell>
                  <TableCell className="text-right">
                    {report.status === 'open' ? (
                      <Button variant="outline" size="sm" aria-label={`${report.name ?? '삭제된 사용자'} 신고 처리 완료`} disabled={close.isPending} onClick={() => close.mutate(report.id)}>
                        처리 완료
                      </Button>
                    ) : (
                      <span className="text-xs text-ink-3 tabular-nums">{report.handledAt ? formatDateTime(report.handledAt) : ''}</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>
    </div>
  )
}
