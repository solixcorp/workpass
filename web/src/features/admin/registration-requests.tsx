import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import { koreanText } from '@/lib/governance'
import type { RegistrationConfig, RegistrationRequest } from '@/lib/registration'
import { useAdminAccess } from '@/lib/use-admin-access'
import { CopyField } from './integration/parts'
import { registrationRequestsQuery, REQUESTS_PATH } from './registration-requests-query'

const FIRST = 5

/**
 * Who asked for an account, and the approval that makes it. Nothing at all for an administrator who may not
 * see them or while nobody ever asked; one line when nobody waits. It asks the server itself, so it can stand
 * on any page.
 */
export function RegistrationRequests() {
  const { can } = useAdminAccess()
  return can('GET', REQUESTS_PATH) ? <Requests /> : null
}

function Requests() {
  const queryClient = useQueryClient()
  const query = useQuery(registrationRequestsQuery)
  const requests = query.data ?? []
  const waiting = requests.filter((request) => request.status === 'pending_approval')
  // Accounts made without an approval leave no request, so these are the ones somebody decided.
  const done = requests.filter((request) => request.status !== 'pending_approval')
  const config = useQuery({
    queryKey: ['admin', 'registration-config'],
    queryFn: () => apiFetch<RegistrationConfig>('/api/admin/registration/config'),
    enabled: requests.length > 0,
  })
  const [past, setPast] = useState(false)
  const [doomed, setDoomed] = useState<RegistrationRequest | null>(null)
  const [refusing, setRefusing] = useState(false)
  // The link opens the new account, so it lives in this dialog only and goes when it closes.
  const [link, setLink] = useState<{ request: RegistrationRequest; url: string } | null>(null)
  const delivery = useQuery({
    queryKey: ['admin', 'delivery'],
    queryFn: () => apiFetch<{ email: { available: boolean } }>('/api/admin/delivery'),
    enabled: link !== null,
  })

  const refresh = () => queryClient.invalidateQueries({ queryKey: registrationRequestsQuery.queryKey })
  const approve = useMutation({
    mutationFn: (request: RegistrationRequest) => apiFetch<{ activationUrl: string }>(`${REQUESTS_PATH}/${request.id}/approve`, { method: 'POST', body: '{}' }),
    onSuccess: ({ activationUrl }, request) => {
      setLink({ request, url: activationUrl })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
    },
    onError: (cause: unknown) => toast.error(koreanText(cause, '승인하지 못했어요. 같은 이메일의 계정이 이미 있는지 확인해 주세요.')),
    onSettled: refresh,
  })
  const reject = useMutation({
    mutationFn: (id: string) => apiFetch(`${REQUESTS_PATH}/${id}/reject`, { method: 'POST', body: '{}' }),
    onSuccess: () => toast.success('신청을 거절했어요.'),
    onError: (cause: unknown) => toast.error(koreanText(cause, '거절하지 못했어요. 잠시 후 다시 시도하세요.')),
    onSettled: () => {
      setRefusing(false)
      return refresh()
    },
  })

  const labels = new Map(config.data?.fields.map((field) => [field.key, field.label]))
  const busy = approve.isPending || reject.isPending

  if (query.isPending || (requests.length === 0 && !query.error)) return null

  return (
    <section aria-label="계정 신청" className="flex min-w-0 flex-col gap-3">
      {query.error ? (
        <Alert variant="destructive">
          <AlertDescription>계정 신청을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : (
        <>
          <div className="flex min-h-[30px] flex-wrap items-center justify-between gap-x-4 gap-y-1">
            <div className="flex flex-col gap-0.5">
              <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">계정 신청{waiting.length ? ` ${waiting.length}건` : ''}</h2>
              <p className="text-[13px] text-ink-2">{waiting.length ? '승인하면 계정이 생기고 비밀번호 설정 링크가 나와요.' : '기다리는 신청이 없어요.'}</p>
            </div>
            {done.length ? (
              <Button variant="ghost" size="sm" className="max-sm:min-h-10" aria-expanded={past} onClick={() => setPast(!past)}>
                {past ? '지난 신청 접기' : `지난 신청 ${done.length}건`}
              </Button>
            ) : null}
          </div>
          {waiting.length ? (
            <RequestList
              requests={waiting}
              labels={labels}
              busy={busy}
              approving={approve.isPending ? approve.variables.id : null}
              onApprove={(request) => approve.mutate(request)}
              onReject={(request) => {
                setDoomed(request)
                setRefusing(true)
              }}
            />
          ) : null}
          {past ? <RequestList requests={done} labels={labels} /> : null}
        </>
      )}
      <ConfirmDialog
        open={refusing}
        title="이 신청을 거절할까요?"
        description="계정은 생기지 않고, 신청한 사람에게 알림도 가지 않아요. 같은 사람이 다시 신청할 수는 있어요."
        details={
          doomed
            ? [
                { label: '이름', value: doomed.name },
                { label: '이메일', value: doomed.email },
              ]
            : undefined
        }
        confirmLabel="거절"
        pending={reject.isPending}
        onConfirm={() => doomed && reject.mutate(doomed.id)}
        onCancel={() => setRefusing(false)}
      />
      <Dialog open={link !== null} onOpenChange={(open) => !open && setLink(null)}>
        {/* A stray click beside the dialog must not lose a link that is not shown again. */}
        <DialogContent className="sm:max-w-md" onInteractOutside={(event) => event.preventDefault()}>
          <DialogHeader>
            <DialogTitle>계정을 만들었어요</DialogTitle>
            <DialogDescription>
              {link?.request.name} 님이 이 링크에서 비밀번호를 정하면 로그인할 수 있어요.{' '}
              {delivery.data ? (delivery.data.email.available ? `${link?.request.email} 주소로 메일도 보냈어요.` : '메일로는 가지 않으니 링크를 직접 전해 주세요.') : null}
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

function RequestList({
  requests,
  labels,
  busy = false,
  approving = null,
  onApprove,
  onReject,
}: {
  requests: readonly RegistrationRequest[]
  labels: ReadonlyMap<string, string>
  busy?: boolean
  approving?: string | null
  onApprove?: (request: RegistrationRequest) => void
  onReject?: (request: RegistrationRequest) => void
}) {
  const [all, setAll] = useState(false)
  const shown = all ? requests : requests.slice(0, FIRST)
  return (
    <div className="flex flex-col rounded-lg border">
      <ul className="flex flex-col divide-y">
        {shown.map((request) => (
          <li key={request.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
            <div className="flex min-w-0 flex-[1_1_14rem] flex-col gap-0.5 text-[13px] text-ink-2">
              <span className="flex items-center gap-2 text-sm font-medium text-ink">
                <span className="truncate">{request.name}</span>
                {request.status === 'pending_approval' ? null : (
                  <Badge variant={request.status === 'activated' ? 'success' : 'secondary'}>{request.status === 'activated' ? '승인됨' : '거절됨'}</Badge>
                )}
              </span>
              <span className="wrap-anywhere">{request.email}</span>
              {Object.entries(request.attributes).map(([key, value]) => (
                <span key={key} className="wrap-anywhere">
                  {labels.get(key) ?? key}: {String(value)}
                </span>
              ))}
            </div>
            <span className="text-[13px] whitespace-nowrap text-ink-3" title={formatDateTime(request.createdAt)}>
              {formatWhen(request.createdAt)}
            </span>
            {onApprove && onReject ? (
              <div className="ml-auto flex gap-1.5">
                <Button variant="ghost" size="sm" className="max-sm:min-h-10" aria-label={`${request.name} 신청 거절`} disabled={busy} onClick={() => onReject(request)}>
                  거절
                </Button>
                <Button size="sm" className="max-sm:min-h-10" aria-label={`${request.name} 신청 승인`} disabled={busy} onClick={() => onApprove(request)}>
                  {approving === request.id ? <Spinner data-icon="inline-start" /> : null}
                  승인
                </Button>
              </div>
            ) : null}
          </li>
        ))}
      </ul>
      {requests.length > shown.length ? (
        <Button variant="ghost" size="sm" className="m-2 self-center max-sm:min-h-10" onClick={() => setAll(true)}>
          {requests.length - shown.length}건 더 보기
        </Button>
      ) : null}
    </div>
  )
}
