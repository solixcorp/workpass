import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { koreanText } from '@/lib/governance'
import type { RegistrationConfig, RegistrationRequest } from '@/lib/registration'
import { CopyField } from './integration/parts'

const requestsKey = ['admin', 'registration-requests'] as const
const requestsPath = '/api/admin/registration/requests'

/** Who asked for an account, and the approval that makes it. */
export function RegistrationRequests() {
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: requestsKey,
    queryFn: async () => (await apiFetch<{ requests: RegistrationRequest[] }>(requestsPath)).requests,
  })
  const config = useQuery({ queryKey: ['admin', 'registration-config'], queryFn: () => apiFetch<RegistrationConfig>('/api/admin/registration/config') })
  const delivery = useQuery({ queryKey: ['admin', 'delivery'], queryFn: () => apiFetch<{ email: { available: boolean } }>('/api/admin/delivery') })
  const [view, setView] = useState<'waiting' | 'done'>('waiting')
  // The link opens the new account, so it lives in this dialog only and goes when it closes.
  const [link, setLink] = useState<{ request: RegistrationRequest; url: string } | null>(null)

  const refresh = () => queryClient.invalidateQueries({ queryKey: requestsKey })
  const approve = useMutation({
    mutationFn: (request: RegistrationRequest) => apiFetch<{ activationUrl: string }>(`${requestsPath}/${request.id}/approve`, { method: 'POST', body: '{}' }),
    onSuccess: ({ activationUrl }, request) => {
      setLink({ request, url: activationUrl })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
    },
    onError: (cause: unknown) => toast.error(koreanText(cause, '승인하지 못했어요. 같은 이메일의 계정이 이미 있는지 확인해 주세요.')),
    onSettled: refresh,
  })
  const reject = useMutation({
    mutationFn: (id: string) => apiFetch(`${requestsPath}/${id}/reject`, { method: 'POST', body: '{}' }),
    onSuccess: () => toast.success('신청을 거절했어요.'),
    onError: (cause: unknown) => toast.error(koreanText(cause, '거절하지 못했어요.')),
    onSettled: refresh,
  })

  const waiting = (query.data ?? []).filter((request) => request.status === 'pending_approval')
  // Accounts made without an approval leave no request, so these are the ones somebody decided.
  const done = (query.data ?? []).filter((request) => request.status !== 'pending_approval')
  const shown = view === 'waiting' ? waiting : done
  const labels = new Map(config.data?.fields.map((field) => [field.key, field.label]))
  const busy = approve.isPending || reject.isPending

  // Without approvals, now or before, there is nothing to show here.
  if (query.data?.length === 0 && !config.data?.requireAdminApproval) return null

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">계정 신청</h2>
        <p className="text-[13px] text-ink-2">승인하면 계정이 생기고 비밀번호 설정 링크가 나와요. 거절해도 신청한 사람에게 알림은 가지 않아요.</p>
      </div>
      {done.length ? (
        <Tabs value={view} onValueChange={(value) => setView(value as typeof view)}>
          <TabsList aria-label="계정 신청">
            <TabsTrigger value="waiting">처리 전{waiting.length ? ` ${waiting.length}` : ''}</TabsTrigger>
            <TabsTrigger value="done">처리 완료</TabsTrigger>
          </TabsList>
        </Tabs>
      ) : null}
      {query.error ? (
        <Alert variant="destructive">
          <AlertDescription>신청을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : query.isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : shown.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">기다리는 신청이 없어요.</p>
      ) : (
        <ItemGroup className="gap-2">
          {shown.map((request) => (
            <Item key={request.id} variant="outline">
              <ItemContent className="min-w-0 basis-52">
                <ItemTitle>
                  {request.name}
                  {request.status === 'pending_approval' ? null : (
                    <Badge variant={request.status === 'activated' ? 'success' : 'secondary'}>{request.status === 'activated' ? '승인됨' : '거절됨'}</Badge>
                  )}
                </ItemTitle>
                <ItemDescription className="wrap-anywhere">{request.email}</ItemDescription>
                {Object.entries(request.attributes).map(([key, value]) => (
                  <ItemDescription key={key} className="wrap-anywhere">
                    {labels.get(key) ?? key}: {String(value)}
                  </ItemDescription>
                ))}
                <ItemDescription className="tabular-nums">{formatDateTime(request.createdAt)}</ItemDescription>
              </ItemContent>
              {request.status === 'pending_approval' ? (
                <ItemActions>
                  <ConfirmAction
                    title="이 신청을 거절할까요?"
                    description="계정은 생기지 않아요. 같은 사람이 다시 신청할 수는 있어요."
                    details={[
                      { label: '이름', value: request.name },
                      { label: '이메일', value: request.email },
                    ]}
                    confirmLabel="거절"
                    onConfirm={() => reject.mutate(request.id)}
                  >
                    <Button variant="outline" size="sm" aria-label={`${request.name} 신청 거절`} disabled={busy}>
                      거절
                    </Button>
                  </ConfirmAction>
                  <Button size="sm" aria-label={`${request.name} 신청 승인`} disabled={busy} onClick={() => approve.mutate(request)}>
                    {approve.isPending && approve.variables?.id === request.id ? <Spinner data-icon="inline-start" /> : null}
                    승인
                  </Button>
                </ItemActions>
              ) : null}
            </Item>
          ))}
        </ItemGroup>
      )}
      <Dialog open={link !== null} onOpenChange={(open) => !open && setLink(null)}>
        {/* A stray click beside the dialog must not lose a link that is not shown again. */}
        <DialogContent className="sm:max-w-md" onInteractOutside={(event) => event.preventDefault()}>
          <DialogHeader>
            <DialogTitle>계정을 만들었어요</DialogTitle>
            <DialogDescription>
              {link?.request.name} 님이 이 링크에서 비밀번호를 정하면 로그인할 수 있어요.{' '}
              {delivery.data?.email.available ? `${link?.request.email} 주소로 메일도 보냈어요.` : '메일로는 가지 않으니 링크를 직접 전해 주세요.'}
            </DialogDescription>
          </DialogHeader>
          {link ? <CopyField label="비밀번호 설정 링크" value={link.url} /> : null}
          <p className="text-[13px] text-ink-2">한 번만 쓸 수 있고, 이 창을 닫으면 다시 볼 수 없어요. 잃어버리면 사용자 메뉴에서 새 링크를 만드세요.</p>
          <DialogFooter>
            <Button onClick={() => setLink(null)}>확인</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  )
}
