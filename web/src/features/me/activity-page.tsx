import { cn } from 'cn'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2Icon, ChevronDownIcon, MonitorIcon, ShieldAlertIcon, SmartphoneIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { eventLabel } from '@/lib/audit-labels'
import { formatDateTime, formatWhen } from '@/lib/format'
import { myActivityQuery, type MyActivity } from '@/lib/me'
import { deviceName } from '@/features/security/sessions'
import { activityDays, detailText, firstRows, loginPlace, placeText, timeSpan, unusual, whoDid, type ActivityEvent } from './activity'
import { TOUCH } from '@/features/portal/touch'

type Login = MyActivity['logins'][number]

/** Recent sign-ins by device, security events of the last 30 days, and a way to report what is not theirs. */
export function ActivityPage() {
  const activity = useQuery(myActivityQuery)
  const [reporting, setReporting] = useState(false)

  return (
    <div className={cn('mx-auto flex w-full max-w-4xl flex-col gap-8', TOUCH)}>
      <PageHeader
        title="최근 활동"
        description="내 계정에 로그인한 기기와 바뀐 보안 설정이에요."
        actions={
          <Button variant="outline" onClick={() => setReporting(true)}>
            모르는 활동 신고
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
                  <li key={login.loginId} className="flex items-center gap-3 px-4 py-3">
                    {login.os === 'iOS' || login.os === 'Android' ? <SmartphoneIcon className="size-4 shrink-0 text-ink-2" /> : <MonitorIcon className="size-4 shrink-0 text-ink-2" />}
                    <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                      <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
                        {deviceName(login.device)}
                        {login.digestTag ? <span className="text-xs font-normal text-ink-3">기기 #{login.digestTag}</span> : null}
                        {login.current ? <Badge variant="secondary">이 기기</Badge> : null}
                        {login.reported ? <Badge variant="outline">신고함</Badge> : null}
                      </span>
                      <span className="text-[13px] text-ink-2">{loginPlace(login)}</span>
                    </div>
                    <span className="shrink-0 text-right text-xs text-ink-3 tabular-nums" title={`${formatDateTime(login.lastAt)} · 로그인 ${login.count}회`}>
                      {formatWhen(login.lastAt)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <EventsSection events={activity.data.events} here={activity.data.logins.find((login) => login.current) ?? {}} />
        </>
      )}

      <ReportDialog key={String(reporting)} open={reporting} logins={activity.data?.logins ?? []} onClose={() => setReporting(false)} />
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
            <span className="break-words">{[whoDid(item), item.device && deviceName(item.device), detailText(item.detail), item.place && placeText(item.place), item.ip].filter(Boolean).join(' · ')}</span>
          </li>
        ))}
      </ul>
    </details>
  )
}

const OTHER = 'other'

/** One place to report from: which sign-in it was, or something else, and a word about it if they like. */
function ReportDialog({ open, logins, onClose }: { open: boolean; logins: Login[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [summary, setSummary] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [picked, setPicked] = useState<string | null>(null)
  // Their own browser is not a stranger's, and one already reported is with the administrator.
  const choices = logins.filter((login) => !login.current && !login.reported)
  const loginId = picked === OTHER ? undefined : (picked ?? undefined)

  const send = useMutation({
    mutationFn: () => apiFetch('/api/me/suspicious-reports', { method: 'POST', body: JSON.stringify({ loginId, summary: summary.trim() }) }),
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
    <Dialog open={open} onOpenChange={(next) => !next && !send.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>모르는 활동 신고</DialogTitle>
            <DialogDescription>내가 하지 않은 로그인이나 변경을 관리자에게 알려요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            {choices.length ? (
              <FieldSet>
                <FieldLegend variant="label">어떤 활동인가요?</FieldLegend>
                <RadioGroup value={picked ?? ''} onValueChange={setPicked} className="max-h-60 overflow-y-auto">
                  {choices.map((login) => (
                    <Choice key={login.loginId} value={login.loginId} label={`${deviceName(login.device)}에서 로그인`} description={`${loginPlace(login)} · ${formatWhen(login.lastAt)}`} />
                  ))}
                  <Choice value={OTHER} label="다른 활동" />
                </RadioGroup>
              </FieldSet>
            ) : null}
            <Field>
              <FieldLabel htmlFor="report-summary">자세한 내용 (선택)</FieldLabel>
              <Textarea id="report-summary" rows={3} maxLength={500} value={summary} onChange={(event) => setSummary(event.target.value)} />
            </Field>
          </FieldGroup>
          <p className="text-[13px] text-ink-2">신고해도 계정이 잠기지는 않아요. 급하면 비밀번호를 바꾸고 다른 기기에서 로그아웃하세요.</p>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={send.isPending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={send.isPending || (choices.length > 0 && !picked)}>
              {send.isPending ? <Spinner data-icon="inline-start" /> : null}
              신고
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function Choice({ value, label, description }: { value: string; label: string; description?: string }) {
  return (
    <Field orientation="horizontal">
      <RadioGroupItem id={`report-${value}`} value={value} />
      <FieldContent>
        <FieldLabel htmlFor={`report-${value}`}>{label}</FieldLabel>
        {description ? <FieldDescription>{description}</FieldDescription> : null}
      </FieldContent>
    </Field>
  )
}
