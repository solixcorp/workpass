import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useLocation } from '@tanstack/react-router'
import { CheckIcon, LaptopIcon, MonitorSmartphoneIcon, SmartphoneIcon, XIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Flagged } from '@/components/country-flag'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Facts, networkText, RiskValue } from '@/features/security/facts'
import { countryOf, deviceName } from '@/features/security/sessions'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime, formatDay, formatTime } from '@/lib/format'
import { myActivityQuery, periodActivityQuery, securityStateQuery } from '@/lib/me'
import { activityTitle, actorText, detailText, findActivity, isReported, meaning, placeText, theirOwn, whatExactly, type ActivityEvent, type Mark } from './activity'
import { activityDetailQuery } from './activity-detail-query'
import { ActivityBadges, ActivityError, Answer } from './activity-parts'
import { periodInstants, type ActivitySearch, type Period } from './activity-period'
import { ReportDialog, type AfterReport } from './report-dialog'
import { NextSteps } from './report-next'
import { hasSteps, isAdministrators } from './report-steps'
import { useActivityMarks } from './use-activity-marks'

/** The answer of the period the list was of, or the usual one. */
function useActivity(period: Period | null) {
  const usual = useQuery({ ...myActivityQuery, enabled: !period })
  const chosen = useQuery({ ...periodActivityQuery(period ? periodInstants(period) : { from: '', to: '' }), enabled: Boolean(period) })
  return period ? chosen : usual
}

/** One activity: what it was, on which device, from where, and whether it was them. */
export function ActivityDetailPage({ search, period }: { search: ActivitySearch; period: Period | null }) {
  const activity = useActivity(period)
  const marks = useActivityMarks()
  const { id, at } = search
  const events = activity.data && id ? findActivity(activity.data, id) : null
  const back: ActivitySearch = { ...(id ? { id } : {}), ...period, ...(at ? { at } : {}) }

  return (
    <>
      <BackLink to="/activity" search={period ?? {}}>
        보안 활동
      </BackLink>
      {id && activity.isPending ? (
        <Skeleton className="h-96 w-full rounded-lg" />
      ) : events ? (
        <Activity events={events} marks={marks(events[0]!)} back={back} period={period} />
      ) : at ? (
        // A report that names no activity, or a sign-in too old for the list.
        <article className="flex flex-col divide-y rounded-lg border">
          <h1 className="p-4 text-xl font-semibold tracking-[-0.01em] text-ink sm:p-5">신고한 활동</h1>
          <Reported event={null} since={at} back={back} />
        </article>
      ) : activity.error ? (
        <ActivityError query={activity} />
      ) : (
        <PageHeader className="pt-0" title="활동을 찾을 수 없어요" description={period ? '고른 기간의 활동 목록에 없어요.' : '최근 30일 활동 목록에 없어요.'} />
      )}
    </>
  )
}

/** Their recorded no, and what to do about it. */
function Reported({ event, since, back }: { event: ActivityEvent | null; since: string | null; back: ActivitySearch }) {
  const box = useRef<HTMLElement>(null)
  // Straight from sending it, the keyboard and the reader start here.
  const fresh = useLocation({ select: (location) => (location.state as AfterReport).reported })
  useEffect(() => {
    if (fresh) box.current?.focus()
  }, [fresh])

  return (
    <section ref={box} tabIndex={-1} aria-label="내 답" className="flex flex-col gap-5 p-4 outline-none sm:p-5">
      <div className="flex flex-col">
        <Answer yes={false}>{!event ? '모르는 활동이라고 답했어요' : isAdministrators(event) ? '모르는 일이라고 답했어요' : '본인이 아니라고 답했어요'}</Answer>
        <p className="pl-8.5 text-[13px] break-keep text-ink-2">{since ? `${formatDateTime(since)}에 관리자에게 신고했어요.` : '관리자에게 신고했어요.'}</p>
      </div>
      <NextSteps event={event} since={since ?? event!.at} back={back} />
    </section>
  )
}

function Activity({ events, marks, back, period }: { events: ActivityEvent[]; marks: Mark[]; back: ActivitySearch; period: Period | null }) {
  const event = events[0]!
  // The address knows of a report the list could not be read again for.
  const reported = isReported(event) || Boolean(back.at)
  return (
    <article className="flex flex-col divide-y rounded-lg border">
      <div className="flex flex-col gap-4 p-4 sm:p-5">
        <div className="flex flex-col gap-2">
          <p className="flex flex-wrap items-center gap-2 text-[13px] text-ink-2">
            <span className="tabular-nums">
              {formatDay(event.at)} {formatTime(event.at)}
            </span>
            <ActivityBadges marks={marks} />
          </p>
          <h1 className="text-xl font-semibold tracking-[-0.01em] break-keep text-ink">{activityTitle(event)}</h1>
          <p className="text-sm leading-[1.55] text-pretty break-keep text-ink-2">{meaning(event)}</p>
        </div>
        {event.device ? <Device event={event} device={event.device} /> : null}
      </div>
      {/* Once reported, what is left to do comes before the particulars. */}
      {reported ? <Reported event={event} since={event.reportedAt ?? back.at ?? null} back={back} /> : null}
      <div className="p-4 sm:p-5">
        <ActivityFacts events={events} />
      </div>
      {reported ? null : (
        <div className="p-4 sm:p-5">
          <WasItYou event={event} period={period} />
        </div>
      )}
    </article>
  )
}

function Device({ event, device }: { event: ActivityEvent; device: string }) {
  const Icon = /알 수 없는/.test(device) ? MonitorSmartphoneIcon : /iOS|Android/i.test(device) ? SmartphoneIcon : LaptopIcon
  return (
    <div className="flex items-center gap-3">
      <Icon aria-hidden="true" className="size-5 shrink-0 text-ink-2" />
      <p className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium text-ink">
        {deviceName(device)}
        {/* Tells two devices of one name apart. */}
        {event.login?.digestTag ? <span className="font-normal text-ink-3">#{event.login.digestTag}</span> : null}
        {event.login?.current ? <Badge variant="success">지금 쓰는 기기</Badge> : null}
      </p>
    </div>
  )
}

const TIMES_SHOWN = 5

/** Every time of a run, newest first, the older ones folded away. */
function Times({ events }: { events: ActivityEvent[] }) {
  const [all, setAll] = useState(false)
  // An address beside a time only when they were not all the same one.
  const differ = new Set(events.map((event) => event.ip)).size > 1
  return (
    <span className="flex flex-col items-start gap-0.5 tabular-nums">
      {(all ? events : events.slice(0, TIMES_SHOWN)).map((event) => (
        <span key={event.id} className="flex flex-wrap gap-x-2">
          <span>{formatDateTime(event.at)}</span>
          {differ && event.ip ? <span className="text-ink-3">{event.ip}</span> : null}
        </span>
      ))}
      {events.length > TIMES_SHOWN ? (
        <Button variant="ghost" size="sm" className="-ml-2.5 text-ink-2" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? '접기' : `${events.length - TIMES_SHOWN}번 더 보기`}
        </Button>
      ) : null}
    </span>
  )
}

function ActivityFacts({ events }: { events: ActivityEvent[] }) {
  const event = events[0]!
  const own = theirOwn(event)
  // The server gives no address or device of somebody else.
  const detail = useQuery({ ...activityDetailQuery(event.id), enabled: own })
  const ips = [...new Set(events.map((item) => item.ip).filter(Boolean))].join(', ')
  const place = event.place ? placeText(event.place) : null
  const what = whatExactly(event)
  const step = event.category === 'sign_in_step_added' || event.category === 'sign_in_step_removed'

  const fromServer = (value: (data: NonNullable<typeof detail.data>) => ReactNode) =>
    detail.data ? (
      value(detail.data)
    ) : detail.error ? (
      <span className="flex flex-wrap items-center gap-2 text-ink-2">
        불러오지 못했어요.
        <Button variant="outline" size="sm" disabled={detail.isFetching} onClick={() => void detail.refetch()}>
          다시 불러오기
        </Button>
      </span>
    ) : (
      <Skeleton className="my-0.5 h-4 w-32" />
    )

  // What they did themselves lists where it came from even when nothing was recorded; another's leaves it out.
  const items: Array<{ label: string; value: ReactNode } | false> = [
    { label: '시간', value: <Times events={events} /> },
    (own || Boolean(ips)) && { label: 'IP', value: ips },
    (own || Boolean(place)) && { label: '대략적인 위치', value: place ? <Flagged code={countryOf(event.place)}>{place}</Flagged> : null },
    own && { label: '통신망', value: fromServer((data) => networkText(data.network)) },
    own && { label: '기기 위험도', value: fromServer((data) => <RiskValue risk={data.risk} />) },
    Boolean(event.appName) && { label: '앱', value: event.appName },
    Boolean(what) && { label: step ? '로그인 단계' : event.category === 'suspicious_activity' ? '감지된 일' : '인증 방법', value: what },
    Boolean(detailText(detail.data?.method)) && { label: '로그인 방법', value: detailText(detail.data?.method) },
    !own && { label: '누가', value: actorText(event) },
    Boolean(event.login && event.login.count > 1) && { label: '횟수', value: `이 기기에서 ${event.login?.count}번 로그인했어요.` },
  ]
  return <Facts items={items.filter((item): item is { label: string; value: ReactNode } => Boolean(item))} />
}

/** Their word on it. Yes is remembered; no goes to the administrators. */
function WasItYou({ event, period }: { event: ActivityEvent; period: Period | null }) {
  const queryClient = useQueryClient()
  const state = useQuery(securityStateQuery)
  const [reporting, setReporting] = useState(false)
  const confirm = useMutation({
    mutationFn: () => apiFetch(`/api/me/activity/${encodeURIComponent(event.id)}/confirm`, { method: 'POST' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: securityStateQuery.queryKey }),
    // Reported in the meantime, in another window: show that answer.
    onError: (error) => (error instanceof ApiError && error.status === 409 ? queryClient.invalidateQueries({ queryKey: myActivityQuery.queryKey }) : undefined),
  })
  const confirmed = confirm.isSuccess || state.data?.confirmedActivity.includes(event.id)
  const title = activityTitle(event)
  const what = event.login && event.device ? `${deviceName(event.device)}에서 로그인` : title

  let content: ReactNode
  if (!theirOwn(event))
    content = (
      <Button variant="outline" className="self-start" onClick={() => setReporting(true)}>
        모르는 활동 신고
      </Button>
    )
  else if (confirmed)
    content = (
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        {/* The buttons are gone: the keyboard stays here instead of falling to the top of the page. */}
        <div ref={confirm.isSuccess ? (node) => node?.focus() : undefined} tabIndex={-1} role="status" className="outline-none">
          <Answer yes>본인이 한 활동으로 확인했어요</Answer>
        </div>
        <Button variant="ghost" className="text-ink-2" onClick={() => setReporting(true)}>
          제가 아니에요
        </Button>
      </div>
    )
  else if (state.isPending) content = <Skeleton className="h-20 w-full" />
  else
    content = (
      <>
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">본인이 한 활동인가요?</h2>
        {confirm.error ? (
          <Alert variant="destructive">
            <AlertDescription>{confirm.error instanceof ApiError && /[가-힣]/.test(confirm.error.message) ? confirm.error.message : '확인하지 못했어요.'}</AlertDescription>
          </Alert>
        ) : null}
        {/* Told apart by fill and sign as well as by colour. */}
        <div className="grid gap-2 sm:max-w-md sm:grid-cols-2">
          <Button variant="destructive-ghost" className="min-h-10 border-danger/25 bg-danger-soft" disabled={confirm.isPending} onClick={() => setReporting(true)}>
            <XIcon data-icon="inline-start" />
            아니요, 제가 아니에요
          </Button>
          <Button variant="outline" className="min-h-10" disabled={confirm.isPending} onClick={() => confirm.mutate()}>
            {confirm.isPending ? <Spinner data-icon="inline-start" /> : <CheckIcon data-icon="inline-start" className="text-ok-text" />}
            네, 제가 했어요
          </Button>
        </div>
      </>
    )

  return (
    <div className="flex flex-col gap-3">
      {content}
      <ReportDialog open={reporting} about={{ what: `${what} · ${formatDateTime(event.at)}`, loginId: event.login?.loginId, eventId: event.login ? undefined : event.id, period, stepless: !hasSteps(event) }} onClose={() => setReporting(false)} />
    </div>
  )
}
