import { useQuery } from '@tanstack/react-query'
import { AppWindowIcon, ShieldAlertIcon, ShieldCheckIcon } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { activityDays, activityTitle, whatExactly } from '@/features/me/activity'
import { ActivityBadges, ActivityError } from '@/features/me/activity-parts'
import { useActivityMarks } from '@/features/me/use-activity-marks'
import { formatWhen } from '@/lib/format'
import { myActivityQuery } from '@/lib/me'
import { LinkRow, Rows } from './row'

const SHOWN = 3

/** The latest things that happened to the account, and the way to all of them. */
export function RecentActivity() {
  const activity = useQuery(myActivityQuery)
  const marks = useActivityMarks()
  const rows = activity.data ? activityDays(activity.data.events).flatMap((day) => day.rows) : []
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
        <p className="text-[13px] text-ink-2">최근 30일 동안 계정에서 바뀐 것이나 의심스러운 활동이 없어요.</p>
      ) : (
        <Rows>
          {rows.slice(0, SHOWN).map(({ id, events }) => {
            const event = events[0]!
            const suspicious = event.category === 'suspicious_sign_in' || event.category === 'suspicious_activity'
            return (
              <LinkRow
                key={id}
                icon={suspicious ? ShieldAlertIcon : event.category === 'app_access_granted' ? AppWindowIcon : ShieldCheckIcon}
                tone={suspicious ? 'danger' : undefined}
                title={
                  <>
                    {activityTitle(event)}
                    <ActivityBadges marks={marks(event)} />
                  </>
                }
                hint={[whatExactly(event), formatWhen(event.at)].filter(Boolean).join(' · ')}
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
