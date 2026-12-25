import { cn } from 'cn'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { ChevronRightIcon } from 'lucide-react'
import { useLayoutEffect, useState } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { TOUCH } from '@/features/portal/touch'
import { Rows } from '@/features/security/row'
import { deviceName } from '@/features/security/sessions'
import { formatDateTime, formatTime } from '@/lib/format'
import { myActivityQuery, periodActivityQuery } from '@/lib/me'
import { activityDays, activityTitle, firstRows, unusual, type ActivityEvent, type Mark } from './activity'
import { ActivityDetailPage } from './activity-detail-page'
import { ActivityBadges, ActivityError } from './activity-parts'
import { activitySearch, lastDays, periodInstants, periodOf, periodPhrase, type Period } from './activity-period'
import { PeriodFilter } from './period-filter'
import { ReportDialog } from './report-dialog'
import { useActivityMarks } from './use-activity-marks'

const PAGE = 20
/** The server sends no more than this of a chosen period. */
const FULL = 200

/**
 * What changed on the account and what looked wrong, by day: the last 30 days or a chosen period (`?from=&to=`), and a
 * way to report what is not theirs. Reached from 보안. Each of them has a page of its own at `?id=`.
 */
export function ActivityPage() {
  const search = activitySearch(useSearch({ strict: false }))
  const period = periodOf(search)
  const opened = search.id ?? search.at ?? null
  // Kept here so that coming back from an activity shows as much of the list as before. Another period starts anew.
  const key = period ? `${period.from} ${period.to}` : ''
  const [shown, setShown] = useState({ key, count: PAGE })
  const count = shown.key === key ? shown.count : PAGE
  // Same route, another page: it starts at the top like any other.
  useLayoutEffect(() => {
    window.scrollTo(0, 0)
  }, [opened])

  return (
    <div className={cn('mx-auto flex w-full max-w-3xl flex-col gap-6 pt-6', TOUCH)}>
      {opened ? <ActivityDetailPage key={opened} search={search} period={period} /> : <ActivityList period={period} count={count} onMore={() => setShown({ key, count: count + PAGE })} />}
    </div>
  )
}

function ActivityList({ period, count, onMore }: { period: Period | null; count: number; onMore: () => void }) {
  // Always read: which place is the usual one, and what can be reported, do not depend on the period.
  const recent = useQuery(myActivityQuery)
  // The days before stay, dimmed, until the chosen ones are there.
  const chosen = useQuery({ ...periodActivityQuery(periodInstants(period ?? lastDays(1))), enabled: Boolean(period), placeholderData: keepPreviousData })
  const activity = period ? chosen : recent
  const data = period ? (chosen.data ?? (chosen.isPending ? recent.data : undefined)) : recent.data
  const waiting = period ? chosen.isPlaceholderData || chosen.isPending : false
  const marks = useActivityMarks()
  const [reporting, setReporting] = useState(false)

  return (
    <>
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader
          className="pt-0"
          title={period ? '보안 활동' : '최근 보안 활동'}
          description={`${period ? periodPhrase(period) : '최근 30일 동안'} 계정에서 바뀐 것과 의심스러운 활동이에요.`}
          actions={
            <Button variant="outline" onClick={() => setReporting(true)}>
              모르는 활동 신고
            </Button>
          }
        />
      </div>

      <PeriodFilter period={period} />

      {data ? (
        <div aria-busy={waiting} inert={waiting} className={cn('flex flex-col gap-6 transition-opacity duration-(--dur)', waiting && 'opacity-50')}>
          {data.completeSince && !waiting ? (
            <p className="text-[13px] text-pretty break-keep text-ink-2">
              {/* The answer also ends early where old records are cleaned up. */}
              {data.events.length >= FULL || data.logins.length >= FULL ? `기록이 많아서 ${formatDateTime(data.completeSince)}부터의 활동만 보여요. 그 전은 기간을 더 짧게 골라서 보세요.` : '오래된 기록은 지워졌을 수 있어요.'}
            </p>
          ) : null}
          <Days events={data.events} here={recent.data?.logins.find((login) => login.current) ?? {}} marks={marks} count={count} onMore={onMore} period={period} />
        </div>
      ) : activity.error ? (
        <ActivityError query={activity} />
      ) : (
        <Skeleton className="h-64 w-full rounded-lg" />
      )}

      <ReportDialog open={reporting} events={activityDays(recent.data?.events ?? []).flatMap((day) => day.rows.map((row) => row.events[0]!))} logins={recent.data?.logins ?? []} onClose={() => setReporting(false)} />
    </>
  )
}

type Here = { location?: string | null }
type Marks = (event: ActivityEvent) => Mark[]

function Days({ events, here, marks, count, onMore, period }: { events: ActivityEvent[]; here: Here; marks: Marks; count: number; onMore: () => void; period: Period | null }) {
  const days = activityDays(events)
  const rows = days.reduce((total, day) => total + day.rows.length, 0)
  if (rows === 0) return <Nothing period={period} />
  return (
    <>
      {firstRows(days, count).map((day) => (
        <section key={day.label} className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{day.label}</h2>
          <Rows>
            {day.rows.map((row) => (
              <EventRow key={row.id} events={row.events} here={here} marks={marks(row.events[0]!)} period={period} />
            ))}
          </Rows>
        </section>
      ))}
      {rows > count ? (
        <Button variant="ghost" size="sm" className="self-center" onClick={onMore}>
          더 보기
        </Button>
      ) : null}
    </>
  )
}

function Nothing({ period }: { period: Period | null }) {
  if (!period) return <p className="text-[13px] text-ink-2">최근 30일 동안 계정에서 바뀐 것이나 의심스러운 활동이 없어요.</p>
  return (
    <div className="flex flex-col items-start gap-3">
      <p className="text-[13px] text-pretty break-keep text-ink-2">이 기간에는 계정에서 바뀐 것이나 의심스러운 활동이 없어요.</p>
      <Button variant="outline" size="sm" asChild>
        <Link to="/activity">최근 30일 보기</Link>
      </Button>
    </div>
  )
}

/** When, what and on which device; the whole row opens the activity's page. */
function EventRow({ events, here, marks, period }: { events: ActivityEvent[]; here: Here; marks: Mark[]; period: Period | null }) {
  const event = events[0]!
  const device = event.device ? deviceName(event.device) : null
  const note = unusual(event, here).join(' · ')
  return (
    <li>
      <Link
        to="/activity"
        search={{ id: event.id, ...period }}
        className="flex min-h-13 items-center gap-3 px-4 py-3 outline-none hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color)"
      >
        <span className="w-17 shrink-0 text-[13px] text-ink-2 tabular-nums">{formatTime(event.at)}</span>
        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium break-keep text-ink">
            {activityTitle(event)}
            {events.length > 1 ? <span className="font-normal text-ink-3 tabular-nums">{events.length}번</span> : null}
            <ActivityBadges marks={marks} />
          </span>
          {note ? <span className="text-[13px] break-keep text-ink-2">{note}</span> : null}
          {device ? <span className="text-[13px] text-ink-2 sm:hidden">{device}</span> : null}
        </span>
        {device ? <span className="w-40 shrink-0 text-[13px] text-ink-2 max-sm:hidden">{device}</span> : <span className="w-40 shrink-0 max-sm:hidden" />}
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
      </Link>
    </li>
  )
}
