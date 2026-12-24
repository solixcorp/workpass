import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckIcon, LaptopIcon, MonitorSmartphoneIcon, SmartphoneIcon, XIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Facts, networkText, RiskValue, type Network, type Risk } from '@/features/security/facts'
import { deviceName } from '@/features/security/sessions'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime, formatDay, formatTime } from '@/lib/format'
import { myActivityQuery, securityStateQuery } from '@/lib/me'
import { activityDays, activityTitle, actorText, detailText, findRow, isReported, meaning, placeText, recentActivity, theirOwn, type ActivityEvent, type Mark } from './activity'
import { ActivityBadges, ActivityError } from './activity-parts'
import { useActivityMarks } from './use-activity-marks'
import { ReportDialog } from './report-dialog'

/** One activity: what it was, on which device, from where, and whether it was them. */
export function ActivityDetailPage({ id }: { id: string }) {
  const activity = useQuery(myActivityQuery)
  const marks = useActivityMarks(activity.data)
  const row = activity.data ? findRow(activityDays(recentActivity(activity.data)), id) : null

  return (
    <>
      <BackLink to="/activity">최근 보안 활동</BackLink>
      {activity.isPending ? (
        <Skeleton className="h-96 w-full rounded-lg" />
      ) : activity.error ? (
        <ActivityError query={activity} />
      ) : row ? (
        <Activity events={row.events} marks={marks(row.events[0]!)} />
      ) : (
        <PageHeader className="pt-0" title="활동을 찾을 수 없어요" description="최근 30일 활동 목록에 없어요." />
      )}
    </>
  )
}

function Activity({ events, marks }: { events: ActivityEvent[]; marks: Mark[] }) {
  const event = events[0]!
  return (
    <article className="flex flex-col divide-y rounded-lg border">
      <div className="flex flex-col gap-4 p-4 sm:p-5">
        <div className="flex flex-col gap-2">
          <p className="flex flex-wrap items-center gap-2 text-[13px] text-ink-2">
            <span className="tabular-nums">
              {formatDay(event.at)} {formatTime(event.at)}
            </span>
            <ActivityBadges marks={marks.filter((mark) => mark !== 'here')} />
          </p>
          <h1 className="text-xl font-semibold tracking-[-0.01em] break-keep text-ink">{activityTitle(event)}</h1>
          <p className="text-sm leading-[1.55] text-pretty break-keep text-ink-2">{meaning(event)}</p>
        </div>
        {event.device ? <Device event={event} device={event.device} /> : null}
      </div>
      <div className="p-4 sm:p-5">
        <ActivityFacts events={events} />
      </div>
      <div className="p-4 sm:p-5">
        <WasItYou event={event} />
      </div>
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
        {event.login?.current ? <Badge variant="secondary">이 기기</Badge> : null}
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

type Detail = { method: string | null; network: Network; risk: Risk | null }

function ActivityFacts({ events }: { events: ActivityEvent[] }) {
  const event = events[0]!
  const own = theirOwn(event)
  // The server gives no address or device of somebody else.
  const detail = useQuery({
    queryKey: ['me', 'activity-detail', event.id],
    queryFn: () => apiFetch<Detail>(`/api/me/activity/${encodeURIComponent(event.id)}`),
    enabled: own,
  })
  const ips = [...new Set(events.map((item) => item.ip).filter(Boolean))].join(', ')
  const place = event.place ? placeText(event.place) : null
  const method = detailText(event.detail)

  const fromServer = (value: (data: Detail) => ReactNode) =>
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
    (own || Boolean(place)) && { label: '대략적인 위치', value: place },
    own && { label: '통신망', value: fromServer((data) => networkText(data.network)) },
    own && { label: '기기 위험도', value: fromServer((data) => <RiskValue risk={data.risk} />) },
    Boolean(method) && (event.detail?.startsWith('sessions:') ? { label: '끝낸 로그인', value: `${event.detail.slice('sessions:'.length)}개` } : { label: '인증 방법', value: method }),
    Boolean(detailText(detail.data?.method)) && { label: '로그인 방법', value: detailText(detail.data?.method) },
    !own && { label: '누가', value: actorText(event) },
    Boolean(event.login && event.login.count > 1) && { label: '횟수', value: `이 기기에서 ${event.login?.count}번 로그인했어요.` },
  ]
  return <Facts items={items.filter((item): item is { label: string; value: ReactNode } => Boolean(item))} />
}

/** Their word on it. Yes is remembered; no goes to the administrators. */
function WasItYou({ event }: { event: ActivityEvent }) {
  const queryClient = useQueryClient()
  const state = useQuery(securityStateQuery)
  const [reporting, setReporting] = useState(false)
  const confirm = useMutation({
    mutationFn: () => apiFetch(`/api/me/activity/${encodeURIComponent(event.id)}/confirm`, { method: 'POST' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: securityStateQuery.queryKey }),
  })
  const confirmed = confirm.isSuccess || state.data?.confirmedActivity.includes(event.id)
  const title = activityTitle(event)
  const what = event.login && event.device ? `${deviceName(event.device)}에서 로그인` : title

  let content: ReactNode
  if (isReported(event)) content = <p className="text-[13px] text-ink-2">관리자에게 신고한 활동이에요.</p>
  else if (!theirOwn(event))
    content = (
      <Button variant="outline" className="self-start" onClick={() => setReporting(true)}>
        모르는 활동 신고
      </Button>
    )
  else if (confirmed)
    content = (
      // The buttons are gone: the keyboard stays here instead of falling to the top of the page.
      <p ref={confirm.isSuccess ? (node) => node?.focus() : undefined} tabIndex={-1} role="status" className="flex items-center gap-2 text-[13px] text-ink-2 outline-none">
        <CheckIcon aria-hidden="true" className="size-4 shrink-0" />
        본인이 한 활동으로 확인했어요
      </p>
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
        <div className="flex flex-col gap-2 sm:flex-row sm:justify-between">
          <Button variant="outline" disabled={confirm.isPending} onClick={() => setReporting(true)}>
            <XIcon data-icon="inline-start" />
            아니요, 제가 아니에요
          </Button>
          <Button variant="outline" disabled={confirm.isPending} onClick={() => confirm.mutate()}>
            {confirm.isPending ? <Spinner data-icon="inline-start" /> : <CheckIcon data-icon="inline-start" />}
            네, 제가 했어요
          </Button>
        </div>
      </>
    )

  return (
    <div className="flex flex-col gap-3">
      {content}
      <ReportDialog open={reporting} about={{ what: `${what} · ${formatDateTime(event.at)}`, loginId: event.login?.loginId, eventId: event.login ? undefined : event.id }} onClose={() => setReporting(false)} />
    </div>
  )
}
