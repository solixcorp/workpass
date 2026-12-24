import { useQuery } from '@tanstack/react-query'
import { LogInIcon, ShieldAlertIcon, ShieldCheckIcon } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { activityDays, activityTitle, recentActivity } from '@/features/me/activity'
import { ActivityBadges, ActivityError } from '@/features/me/activity-parts'
import { useActivityMarks } from '@/features/me/use-activity-marks'
import { formatWhen } from '@/lib/format'
import { myActivityQuery } from '@/lib/me'
import { LinkRow, Rows } from './row'
import { deviceName } from './sessions'

const SHOWN = 3

/** The latest things that happened to the account, and the way to all of them. */
export function RecentActivity() {
  const activity = useQuery(myActivityQuery)
  const marks = useActivityMarks(activity.data)
  const rows = activity.data ? activityDays(recentActivity(activity.data)).flatMap((day) => day.rows) : []
  return (
    <section aria-labelledby="security-activity" className="flex flex-col gap-3">
      <h2 id="security-activity" className="text-md font-semibold tracking-[-0.01em] text-ink">
        최근 보안 활동
      </h2>
      {activity.isPending ? (
        <Skeleton className="h-52 rounded-lg" />
      ) : activity.error ? (
        <ActivityError query={activity} />
      ) : rows.length === 0 ? (
        <p className="text-[13px] text-ink-2">최근 30일 동안 로그인이나 보안 설정 변경이 없어요.</p>
      ) : (
        <Rows>
          {rows.slice(0, SHOWN).map(({ id, events }) => {
            const event = events[0]!
            const failed = event.outcome === 'failure'
            return (
              <LinkRow
                key={id}
                icon={failed ? ShieldAlertIcon : event.login ? LogInIcon : ShieldCheckIcon}
                tone={failed ? 'danger' : undefined}
                title={
                  <>
                    {activityTitle(event)}
                    <ActivityBadges marks={marks(event)} />
                  </>
                }
                hint={[formatWhen(event.at), event.device && deviceName(event.device)].filter(Boolean).join(' · ')}
                to="/activity"
                search={{ id }}
              />
            )
          })}
          <LinkRow title="활동 모두 보기" count={`${rows.length}개`} to="/activity" />
        </Rows>
      )}
    </section>
  )
}
