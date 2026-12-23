import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { InboxIcon } from 'lucide-react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, apiFetch } from '@/lib/api'
import { ScopeList } from './approval-card'

type Request = { id: string; clientName: string; scopes: string[]; bindingMessage: string | null; expiresAt: number }

const pendingQuery = {
  queryKey: ['ciba', 'pending'],
  queryFn: () => apiFetch<{ requests: Request[] }>('/api/ciba/pending'),
  refetchInterval: 10_000,
  retry: false,
}

/** Sign-in requests an app started for this person, waiting for an answer. */
export function CibaPage() {
  const queryClient = useQueryClient()
  const pending = useQuery(pendingQuery)
  const decide = useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) =>
      apiFetch('/api/ciba/decide', { method: 'POST', body: JSON.stringify({ request: id, decision: approve ? 'approve' : 'deny' }) }),
    onSuccess: async (_, { approve }) => {
      toast.success(approve ? '승인했어요.' : '거절했어요.')
      await queryClient.invalidateQueries({ queryKey: pendingQuery.queryKey })
    },
    onError: async () => {
      toast.error('처리하지 못했어요. 요청이 이미 처리됐거나 만료됐을 수 있어요.')
      await queryClient.invalidateQueries({ queryKey: pendingQuery.queryKey })
    },
  })

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-8">
      <PageHeader
        title="로그인 승인 요청"
        description="앱이 내 계정으로 로그인하려고 할 때 여기서 승인하거나 거절해요. 요청은 5분 뒤 만료돼요."
      />
      {pending.isPending ? (
        <Skeleton className="h-32 w-full rounded-lg" />
      ) : pending.error ? (
        <Alert variant={pending.error instanceof ApiError && pending.error.status === 404 ? 'default' : 'destructive'}>
          <AlertDescription>
            {pending.error instanceof ApiError && pending.error.status === 404 ? '이 기능은 사용하지 않도록 설정되어 있어요.' : '요청을 불러오지 못했어요.'}
          </AlertDescription>
        </Alert>
      ) : pending.data.requests.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <InboxIcon />
            </EmptyMedia>
            <EmptyTitle>승인을 기다리는 요청이 없어요</EmptyTitle>
          </EmptyHeader>
        </Empty>
      ) : (
        pending.data.requests.map((request) => (
          <div key={request.id} className="flex flex-col gap-4 rounded-lg border bg-card p-5">
            <p className="text-sm">
              앱 <strong className="font-semibold">{request.clientName}</strong>이(가) 로그인을 요청해요.
            </p>
            {request.bindingMessage ? (
              <div className="flex flex-col gap-1">
                <p className="text-xs text-ink-3">앱이 보낸 확인 문구예요. 기기나 앱 화면에 같은 문구가 보이는지 확인하세요.</p>
                <p className="rounded-md bg-tint px-3 py-2 text-sm">“{request.bindingMessage}”</p>
              </div>
            ) : null}
            <ScopeList scopes={request.scopes} />
            <div className="flex gap-2">
              <Button disabled={decide.isPending} onClick={() => decide.mutate({ id: request.id, approve: true })}>
                승인
              </Button>
              <Button variant="outline" disabled={decide.isPending} onClick={() => decide.mutate({ id: request.id, approve: false })}>
                거절
              </Button>
            </div>
          </div>
        ))
      )}
    </div>
  )
}
