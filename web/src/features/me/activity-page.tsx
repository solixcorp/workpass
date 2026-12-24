import { cn } from 'cn'
import { useQuery } from '@tanstack/react-query'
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
import { formatTime } from '@/lib/format'
import { myActivityQuery } from '@/lib/me'
import { activityDays, activityTitle, firstRows, recentActivity, unusual, type ActivityEvent, type Mark } from './activity'
import { ActivityDetailPage } from './activity-detail-page'
import { ActivityBadges, ActivityError } from './activity-parts'
import { useActivityMarks } from './use-activity-marks'
import { ReportDialog } from './report-dialog'

const PAGE = 20

/**
 * Sign-ins and security changes of the last 30 days by day, and a way to report what is not theirs. Reached from 보안.
 * Each of them has a page of its own at `?id=`.
 */
export function ActivityPage() {
  const { id } = useSearch({ strict: false }) as { id?: unknown }
  const opened = typeof id === 'string' ? id : null
  // Kept here so that coming back from an activity shows as much of the list as before.
  const [count, setCount] = useState(PAGE)
  // Same route, another page: it starts at the top like any other.
  useLayoutEffect(() => {
    window.scrollTo(0, 0)
  }, [opened])

  return (
    <div className={cn('mx-auto flex w-full max-w-3xl flex-col gap-6 pt-6', TOUCH)}>
      {opened ? <ActivityDetailPage key={opened} id={opened} /> : <ActivityList count={count} onMore={() => setCount(count + PAGE)} />}
    </div>
  )
}

function ActivityList({ count, onMore }: { count: number; onMore: () => void }) {
  const activity = useQuery(myActivityQuery)
  const marks = useActivityMarks(activity.data)
  const [reporting, setReporting] = useState(false)

  return (
    <>
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader
          className="pt-0"
          title="최근 보안 활동"
          description="최근 30일 동안의 로그인과 보안 설정 변경이에요."
          actions={
            <Button variant="outline" onClick={() => setReporting(true)}>
              모르는 활동 신고
            </Button>
          }
        />
      </div>

      {activity.isPending ? (
        <Skeleton className="h-64 w-full rounded-lg" />
      ) : activity.error ? (
        <ActivityError query={activity} />
      ) : (
        <Days events={recentActivity(activity.data)} here={activity.data.logins.find((login) => login.current) ?? {}} marks={marks} count={count} onMore={onMore} />
      )}

      <ReportDialog open={reporting} logins={activity.data?.logins ?? []} onClose={() => setReporting(false)} />
    </>
  )
}

type Here = { location?: string | null }
type Marks = (event: ActivityEvent) => Mark[]

function Days({ events, here, marks, count, onMore }: { events: ActivityEvent[]; here: Here; marks: Marks; count: number; onMore: () => void }) {
  const days = activityDays(events)
  const rows = days.reduce((total, day) => total + day.rows.length, 0)
  if (rows === 0) return <p className="text-[13px] text-ink-2">최근 30일 동안 로그인이나 보안 설정 변경이 없어요.</p>
  return (
    <>
      {firstRows(days, count).map((day) => (
        <section key={day.label} className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{day.label}</h2>
          <Rows>
            {day.rows.map((row) => (
              <EventRow key={row.id} events={row.events} here={here} marks={marks(row.events[0]!)} />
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

/** When, what and on which device; the whole row opens the activity's page. */
function EventRow({ events, here, marks }: { events: ActivityEvent[]; here: Here; marks: Mark[] }) {
  const event = events[0]!
  const device = event.device ? deviceName(event.device) : null
  const note = unusual(event, here).join(' · ')
  return (
    <li>
      <Link
        to="/activity"
        search={{ id: event.id } as never}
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
