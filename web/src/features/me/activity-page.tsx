import { cn } from 'cn'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2Icon, ChevronDownIcon, FlagIcon, MonitorIcon, ShieldAlertIcon, SmartphoneIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { eventLabel } from '@/lib/audit-labels'
import { formatDateTime, formatWhen } from '@/lib/format'
import { myActivityQuery, type MyActivity } from '@/lib/me'
import { activityDays, detailText, firstRows, timeSpan, unusual, whoDid, type ActivityEvent } from './activity'
import { TOUCH } from '@/features/portal/touch'

type Login = MyActivity['logins'][number]

/** Recent sign-ins by device, security events of the last 30 days, and a way to report what is not theirs. */
export function ActivityPage() {
  const activity = useQuery(myActivityQuery)
  const [reporting, setReporting] = useState<Login | 'general' | null>(null)

  return (
    <div className={cn('mx-auto flex w-full max-w-4xl flex-col gap-8', TOUCH)}>
      <PageHeader
        title="최근 활동"
        description="모르는 로그인이나 변경이 있으면 알려 주세요."
        actions={
          <Button variant="outline" onClick={() => setReporting('general')}>
            <FlagIcon data-icon="inline-start" />
            의심스러운 활동 신고
          </Button>
        }
      />

      {activity.isPending ? (
        <Skeleton className="h-64 w-full rounded-lg" />
      ) : activity.error ? (
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            활동을 불러오지 못했어요.
            <Button variant="outline" size="sm" disabled={activity.isFetching} onClick={() => void activity.refetch()}>
              다시 불러오기
            </Button>
          </AlertDescription>
        </Alert>
      ) : (
        <>
          <section className="flex flex-col gap-3">
            <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">로그인한 기기</h2>
            {activity.data.logins.length === 0 ? (
              <p className="text-[13px] text-ink-2">아직 기록이 없어요.</p>
            ) : (
              <ul className="flex flex-col divide-y rounded-lg border">
                {activity.data.logins.map((login) => (
                  <li key={login.loginId} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
                    {login.os === 'iOS' || login.os === 'Android' ? <SmartphoneIcon className="size-4 shrink-0 text-ink-2" /> : <MonitorIcon className="size-4 shrink-0 text-ink-2" />}
                    <div className="flex min-w-0 flex-1 basis-56 flex-col gap-0.5">
                      <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
                        {login.device}
                        {login.digestTag ? <span className="text-xs font-normal text-ink-3">기기 #{login.digestTag}</span> : null}
                        {login.current ? <Badge variant="secondary">이 기기</Badge> : null}
                      </span>
                      <span className="text-[13px] text-ink-2" title={`${formatDateTime(login.lastAt)} · 로그인 ${login.count}회`}>
                        {login.location ?? login.ip ?? '위치 알 수 없음'} · {formatWhen(login.lastAt)}
                        {login.count > 1 ? ` · ${login.count}회` : ''}
                      </span>
                    </div>
                    {login.reported ? (
                      <Badge variant="outline">신고함</Badge>
                    ) : (
                      <Button variant="outline" size="sm" aria-label={`${login.device} 로그인 신고`} onClick={() => setReporting(login)}>
                        {login.current ? '신고' : '내가 아니에요'}
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <EventsSection events={activity.data.events} here={activity.data.logins.find((login) => login.current) ?? {}} />
        </>
      )}

      <ReportDialog key={reporting === null ? 'closed' : typeof reporting === 'string' ? reporting : reporting.loginId} target={reporting} onClose={() => setReporting(null)} />
    </div>
  )
}

/** What changed about the account in the last 30 days. A row opens to every occurrence, with where it came from. */
function EventsSection({ events, here }: { events: ActivityEvent[]; here: { device?: string; location?: string | null } }) {
  const [count, setCount] = useState(PAGE)
  const days = activityDays(events)
  const rows = days.reduce((total, day) => total + day.rows.length, 0)
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">최근 30일 보안 활동</h2>
      {days.length === 0 ? <p className="text-[13px] text-ink-2">계정 보안과 관련된 변화가 없어요.</p> : null}
      {firstRows(days, count).map((day) => (
        <div key={day.label} className="flex flex-col gap-1.5">
          <h3 className="text-xs font-medium text-ink-3">{day.label}</h3>
          <ul className="flex flex-col divide-y rounded-lg border">
            {day.rows.map((row) => (
              <li key={row.id}>
                <EventRow events={row.events} here={here} />
              </li>
            ))}
          </ul>
        </div>
      ))}
      {rows > count ? (
        <Button variant="ghost" size="sm" className="self-center" onClick={() => setCount(count + PAGE)}>
          더 보기
        </Button>
      ) : null}
    </section>
  )
}

const PAGE = 10

function EventRow({ events, here }: { events: ActivityEvent[]; here: { device?: string; location?: string | null } }) {
  const event = events[0]!
  const failed = event.outcome === 'failure'
  const note = unusual(event, here).join(' · ')
  return (
    <details className="group">
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-3 rounded-[inherit] px-4 py-2.5 outline-none hover:bg-surface-2 focus-visible:shadow-(--focus-ring) [&::-webkit-details-marker]:hidden">
        {failed ? <ShieldAlertIcon aria-hidden="true" className="size-4 shrink-0 text-danger-text" /> : <CheckCircle2Icon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />}
        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium text-ink">
            {eventLabel(event.type)}
            {events.length > 1 ? <span className="font-normal text-ink-3 tabular-nums">{events.length}번</span> : null}
            {failed ? <Badge variant="destructive">실패</Badge> : null}
            {event.actor === 'administrator' || event.byAdministrator ? <Badge variant="outline">관리자 작업</Badge> : null}
          </span>
          {note ? <span className="text-[13px] text-ink-2">{note}</span> : null}
        </span>
        <span className="shrink-0 text-right text-xs text-ink-3 tabular-nums">{timeSpan(events)}</span>
        <ChevronDownIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3 transition-transform group-open:rotate-180" />
      </summary>
      <ul className="flex flex-col gap-2 px-4 pt-1 pb-3 pl-11 text-xs text-ink-2">
        {events.map((item) => (
          <li key={item.id} className="flex flex-col">
            <span className="text-ink tabular-nums">{formatDateTime(item.at)}</span>
            <span className="break-words">{[whoDid(item), item.device, detailText(item.detail), item.place, item.ip].filter(Boolean).join(' · ')}</span>
          </li>
        ))}
      </ul>
    </details>
  )
}

function ReportDialog({ target, onClose }: { target: Login | 'general' | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [summary, setSummary] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const login = target !== null && target !== 'general' ? target : null

  const send = useMutation({
    mutationFn: () => apiFetch('/api/me/suspicious-reports', { method: 'POST', body: JSON.stringify({ loginId: login?.loginId, summary: summary.trim() }) }),
    onSuccess: async () => {
      toast.success('관리자에게 알렸어요.')
      await queryClient.invalidateQueries({ queryKey: myActivityQuery.queryKey })
      onClose()
    },
    onError: (error) => setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '신고하지 못했어요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    send.mutate()
  }

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && !send.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>의심스러운 활동 신고</DialogTitle>
            <DialogDescription>
              {login ? `${login.device} · ${login.location ?? login.ip ?? '위치 알 수 없음'}에서의 로그인을 내가 한 것이 아니라고 관리자에게 알려요.` : '내가 하지 않은 로그인이나 이상한 계정 활동을 관리자에게 알려요.'}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="report-summary">무슨 일이 있었나요? (선택)</FieldLabel>
              <Textarea id="report-summary" rows={3} maxLength={500} value={summary} onChange={(event) => setSummary(event.target.value)} />
            </Field>
          </FieldGroup>
          <p className="text-[13px] text-ink-2">신고해도 계정이 자동으로 잠기지는 않아요. 바로 조치가 필요하면 비밀번호를 바꾸고 모든 세션을 종료하세요.</p>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={send.isPending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={send.isPending}>
              {send.isPending ? <Spinner data-icon="inline-start" /> : null}
              신고
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
