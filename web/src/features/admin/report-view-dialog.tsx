import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChevronDownIcon } from 'lucide-react'
import { useState } from 'react'
import { cn } from 'cn'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Flagged } from '@/components/country-flag'
import { AuditEventFacts } from '@/features/audit/audit-detail'
import { AuditEventDevice, AuditEventNetwork } from '@/features/audit/event-parts'
import type { AuditEvent, AuditPage } from '@/features/audit/types'
import { IpAddress } from '@/features/network/ip-address'
import { countryOf, namedPlace } from '@/features/security/sessions'
import { apiFetch } from '@/lib/api'
import { eventLabel } from '@/lib/audit-labels'
import { formatExact, formatTime, formatWhen } from '@/lib/format'
import { HIDE_READS } from './list-logic'

export type Report = {
  id: string
  userId: string
  name: string | null
  email: string | null
  summary: string
  createdAt: string
  status: 'open' | 'closed'
  handledAt: string | null
  handledBy: string | null
}

type ReportView = {
  report: Report
  /** When the reported thing happened; null when no record of it is left. */
  at: string | null
  eventId: string | null
  signIn: { ip: string | null; device: string; location: string | null; method: string | null } | null
}

const AROUND_MINUTES = 30

/** One event of the time around it; pressing it opens its details in place. */
function Around({ event, reported }: { event: AuditEvent; reported: boolean }) {
  const [open, setOpen] = useState(false)
  return (
    <li>
      <button
        type="button"
        aria-expanded={open}
        className="flex min-h-11 w-full items-center gap-3 px-4 py-2 text-left outline-none hover:bg-tint focus-visible:shadow-(--ring)"
        onClick={() => setOpen(!open)}
      >
        <span className="w-18 shrink-0 text-xs text-ink-3 tabular-nums">{formatTime(event.occurred_at)}</span>
        <span className="min-w-0 flex-1 text-[13px] break-words text-ink">
          <span className={cn(reported && 'font-semibold')}>{eventLabel(event.event_type)}</span>
          {event.outcome === 'failure' ? <span className="text-danger-text"> · 실패</span> : null}
          {reported ? <span className="text-ink-2"> · 신고한 활동</span> : null}
        </span>
        <ChevronDownIcon aria-hidden="true" className={cn('size-4 shrink-0 text-ink-3 transition-transform', open && 'rotate-180')} />
      </button>
      {open ? (
        <div className="grid gap-3 px-4 pb-3 text-[13px] sm:grid-cols-2 sm:pl-25">
          <AuditEventDevice event={event} />
          <AuditEventNetwork event={event} />
        </div>
      ) : null}
    </li>
  )
}

/** One report: what the person said was not them, what the log knows of it, and what else happened then. */
export function ReportViewDialog({ id, closing, onClose, onHandle }: { id: string | null; closing: boolean; onClose: () => void; onHandle: (id: string) => void }) {
  const view = useQuery({ queryKey: ['admin', 'reports', 'view', id], enabled: id !== null, queryFn: () => apiFetch<ReportView>(`/api/admin/suspicious-reports/${id}`) })
  const eventId = view.data?.eventId ?? null
  const event = useQuery({
    queryKey: ['admin', 'reports', 'event', eventId],
    enabled: eventId !== null,
    queryFn: async () => (await apiFetch<{ event: AuditEvent }>(`/api/admin/audit-events/${eventId}`)).event,
  })
  const at = view.data?.at ?? null
  const userId = view.data?.report.userId
  const around = useQuery({
    queryKey: ['admin', 'reports', 'around', userId, at],
    enabled: Boolean(userId && at),
    queryFn: () => {
      const moment = Date.parse(at!)
      const params = new URLSearchParams({
        userId: userId!,
        from: new Date(moment - AROUND_MINUTES * 60_000).toISOString(),
        to: new Date(moment + AROUND_MINUTES * 60_000).toISOString(),
        // What opening the console leaves behind says nothing here.
        query: HIDE_READS,
        page: '1',
        limit: '50',
      })
      return apiFetch<AuditPage>(`/api/admin/audit-events?${params}`)
    },
  })
  const report = view.data?.report
  const signIn = view.data?.signIn

  return (
    <Dialog open={id !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{report ? `${report.name ?? '삭제된 사용자'} 님의 신고` : '의심 활동 신고'}</DialogTitle>
          <DialogDescription>{report ? `${report.email ?? '이메일 없음'} · ${formatWhen(report.createdAt)} 신고` : null}</DialogDescription>
        </DialogHeader>

        {view.error ? (
          <Alert variant="destructive">
            <AlertDescription>신고를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : !report ? (
          <Skeleton className="h-64 rounded-lg" />
        ) : (
          <div className="flex min-w-0 flex-col gap-6">
            <section className="flex flex-col gap-1">
              <h3 className="text-sm font-semibold text-ink">신고 내용</h3>
              <p className="text-[13px] break-words text-ink-2">{report.summary}</p>
              {report.status === 'closed' && report.handledAt ? (
                <p className="text-xs text-ink-3">
                  {formatWhen(report.handledAt)} {report.handledBy ? `${report.handledBy} 님이 ` : ''}처리했어요.
                </p>
              ) : null}
            </section>

            <section className="flex min-w-0 flex-col gap-2">
              <h3 className="text-sm font-semibold text-ink">신고한 활동</h3>
              {event.data ? (
                <AuditEventFacts event={event.data} />
              ) : eventId && !event.error ? (
                <Skeleton className="h-48 rounded-lg" />
              ) : signIn ? (
                <dl className="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-2 rounded-lg border px-4 py-4 text-[13px]">
                  <dt className="text-ink-3">시각</dt>
                  <dd>{at ? formatExact(at) : '기록 없음'}</dd>
                  <dt className="text-ink-3">기기</dt>
                  <dd>{signIn.device}</dd>
                  <dt className="text-ink-3">위치</dt>
                  <dd>{signIn.location ? <Flagged code={countryOf(signIn.location)}>{namedPlace(signIn.location)}</Flagged> : '기록 없음'}</dd>
                  <dt className="text-ink-3">IP</dt>
                  <dd>
                    <IpAddress ip={signIn.ip} />
                  </dd>
                </dl>
              ) : (
                <p className="text-[13px] text-ink-2">{event.error ? '활동 기록을 불러오지 못했어요.' : '사용자가 특정 활동을 고르지 않고 신고했어요. 로그 전체에서 확인하세요.'}</p>
              )}
            </section>

            {at ? (
              <section className="flex flex-col gap-2">
                <h3 className="text-sm font-semibold text-ink">앞뒤 {AROUND_MINUTES}분 동안의 기록</h3>
                {around.isPending ? (
                  <Skeleton className="h-24 rounded-lg" />
                ) : around.error ? (
                  <p className="text-[13px] text-danger-text">기록을 불러오지 못했어요.</p>
                ) : around.data.events.length === 0 ? (
                  <p className="text-[13px] text-ink-2">다른 기록이 없어요.</p>
                ) : (
                  <ul className="flex flex-col divide-y overflow-hidden rounded-lg border">
                    {around.data.events.map((entry) => (
                      <Around key={entry.id} event={entry} reported={entry.id === eventId} />
                    ))}
                  </ul>
                )}
              </section>
            ) : null}

            {report.status === 'open' ? (
              <p className="text-[13px] text-ink-2">
                사용자가 한 일이 아니라면 먼저{' '}
                <Link to="/admin/users/$id" params={{ id: report.userId }} search={{ tab: 'devices' } as never} className="text-ink underline underline-offset-4">
                  열려 있는 기기를 로그아웃
                </Link>
                하고 비밀번호를 새로 정하게 하세요. 처리 완료를 누르면 신고한 사용자에게 알려요.
              </p>
            ) : null}
          </div>
        )}

        <DialogFooter className="sm:justify-between">
          {report ? (
            <Button asChild variant="ghost">
              <Link to="/admin/users/$id" params={{ id: report.userId }} search={{ tab: 'logs' } as never}>
                이 사용자의 전체 로그
              </Link>
            </Button>
          ) : (
            <span />
          )}
          {report?.status === 'open' ? (
            <Button disabled={closing} onClick={() => onHandle(report.id)}>
              {closing ? <Spinner data-icon="inline-start" /> : null}
              처리 완료
            </Button>
          ) : (
            <Button variant="outline" onClick={onClose}>
              닫기
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
