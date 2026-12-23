import {
  BellIcon,
  FlagIcon,
  HandHelpingIcon,
  KeyRoundIcon,
  MonitorIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  UserRoundIcon,
  type LucideIcon,
} from 'lucide-react'
import { cn } from 'cn'
import { useState } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { monogram } from '@/features/portal/launcher'
import { exactTime, noticeTime, type NoticeMark as Mark } from './notice'
import type { AppsByName } from './notice-shared'

/** What the bell's panel and the notifications page both draw: the leading mark, the sentence, the time. */

const ICONS: Record<Exclude<Mark, 'app'>, LucideIcon> = {
  request: HandHelpingIcon,
  device: MonitorIcon,
  warning: ShieldAlertIcon,
  password: KeyRoundIcon,
  factor: ShieldCheckIcon,
  account: UserRoundIcon,
  phone: SmartphoneIcon,
  report: FlagIcon,
  other: BellIcon,
}

/** An app's logo as the launcher shows it, or the first letter of its name. */
export function AppMark({ name, apps, className }: { name: string; apps: AppsByName; className?: string }) {
  const icon = apps.get(name)?.icon
  const [broken, setBroken] = useState<string | null>(null)
  return (
    <span
      aria-hidden="true"
      className={cn(
        'relative flex size-9 shrink-0 items-center justify-center overflow-hidden rounded-md bg-surface-2 text-sm font-medium text-ink-2 after:absolute after:inset-0 after:rounded-[inherit] after:shadow-[inset_0_0_0_1px_var(--border)] has-[img]:bg-transparent',
        className,
      )}
    >
      {icon && icon !== broken ? <img src={icon} alt="" className="size-full object-contain" onError={() => setBroken(icon)} /> : apps.pending ? null : monogram(name)}
    </span>
  )
}

/** The app's logo where there is one, else a plain icon in the same space. */
export function NoticeMark({ mark, app, warn, apps }: { mark: Mark; app: string | null; warn: boolean; apps: AppsByName }) {
  if (app && (mark === 'app' || apps.get(app)?.icon)) return <AppMark name={app} apps={apps} />
  const Icon = mark === 'app' ? BellIcon : ICONS[mark]
  return (
    <span aria-hidden="true" className={cn('flex size-9 shrink-0 items-center justify-center', warn ? 'text-warn' : 'text-ink-2')}>
      <Icon className="size-5" />
    </span>
  )
}

export function NoticeTime({ at, now, underHeading, className }: { at: string; now: number; underHeading?: boolean; className?: string }) {
  const exact = exactTime(at)
  return (
    <time dateTime={at} title={exact} className={cn('shrink-0 text-xs leading-5 whitespace-nowrap text-ink-3 tabular-nums', className)}>
      <span aria-hidden="true">{noticeTime(at, now, underHeading)}</span>
      <span className="sr-only">{exact}</span>
    </time>
  )
}

/** Beside the heavier sentence, what tells an unread notice from a read one. */
export function UnreadDot({ unread, className }: { unread: boolean; className?: string }) {
  return (
    <span className={cn('flex h-5 w-1.5 shrink-0 items-center', className)}>
      {unread ? (
        <span className="size-1.5 rounded-full bg-info">
          <span className="sr-only">읽지 않음</span>
        </span>
      ) : null}
    </span>
  )
}

/** Entries on their way: the mark, the sentence and, here and there, the second line. */
export function NoticeSkeletons({ count, className }: { count: number; className?: string }) {
  return (
    <div role="status" aria-label="알림을 불러오는 중">
      {Array.from({ length: count }, (_, index) => (
        <div key={index} className={cn('flex gap-3 py-2.5', className)}>
          <Skeleton className="size-9 shrink-0 rounded-md" />
          <div className="flex min-h-9 flex-1 flex-col justify-center gap-2">
            <Skeleton className={cn('h-3', ['w-3/5', 'w-2/5', 'w-1/2'][index % 3])} />
            {index % 3 === 1 ? <Skeleton className="h-2.5 w-1/3" /> : null}
          </div>
        </div>
      ))}
    </div>
  )
}
