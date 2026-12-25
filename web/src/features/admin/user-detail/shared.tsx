import { useQuery } from '@tanstack/react-query'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from 'cn'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'

/** Detail queries share the `admin/users` prefix so the user actions refresh them. */
export function useUserData<T>(id: string, part: string) {
  return useQuery({
    queryKey: ['admin', 'users', 'detail', id, part],
    queryFn: () => apiFetch<T>(`/api/admin/users/${id}/${part}`),
  })
}

export function Panel({ title, description, action, children }: { title: string; description?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="flex min-w-0 flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
          {description ? <p className="text-[13px] text-ink-2">{description}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

/**
 * One part of a tab: its name, how many and one line about it together, the action at the end of that line, the
 * list right under it. On a phone the line about it moves below the name, so the action stays beside the name.
 */
export function Section({ title, count, about, action, className, children }: { title: string; count?: number; about?: ReactNode; action?: ReactNode; className?: string; children?: ReactNode }) {
  return (
    <section className={cn('flex min-w-0 flex-col gap-2.5', className)}>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 sm:flex sm:items-baseline">
        <h2 className="shrink-0 text-md font-semibold tracking-[-0.01em] text-ink">
          {title}
          {count ? <span className="ml-1.5 font-normal text-ink-3 tabular-nums">{count}</span> : null}
        </h2>
        {about ? <p className="col-span-2 text-[13px] text-pretty text-ink-2 max-sm:order-last sm:min-w-0 sm:flex-1">{about}</p> : null}
        {action ? <div className="sm:ml-auto sm:shrink-0">{action}</div> : null}
      </div>
      {children}
    </section>
  )
}

/** A control and the sentence that says what it does, or that there is nothing yet: the head of a one-list tab. */
export function Controls({ children, about }: { children?: ReactNode; about: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
      {children}
      <p className="min-w-0 text-[13px] text-pretty text-ink-2">{about}</p>
    </div>
  )
}

/** Short facts, one per hairline row, lined up with the tables' cells. */
export function Facts({ className, ...props }: ComponentProps<'dl'>) {
  return <dl className={cn('divide-y border-y text-[13px]', className)} {...props} />
}

export function Fact({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-x-4 px-2 py-2.5 sm:grid-cols-[11rem_minmax(0,1fr)]">
      <dt className="text-ink-2">{label}</dt>
      <dd className="min-w-0 wrap-anywhere text-ink">{children}</dd>
    </div>
  )
}

/** What a table's hidden columns say, under the name on a phone: each part stays whole and wraps as one. */
export const Under = ({ parts, className }: { parts: ReadonlyArray<string | null | undefined | false>; className?: string }) => (
  <span className={cn('mt-0.5 flex flex-wrap gap-x-2.5 text-xs font-normal whitespace-normal text-ink-2 tabular-nums md:hidden', className)}>
    {parts.map((part, index) => (part ? <span key={index}>{part}</span> : null))}
  </span>
)

/**
 * For the short lists of this page: the checkboxes are always out, as a waiting one would leave an unexplained gap
 * before the names, and the row's own button ends where the row does.
 */
export const PICKABLE = 'md:[&_[data-pick-box]]:opacity-100! [&_td:last-child>button]:-mr-2'

export function Loading() {
  return (
    <div className="flex flex-col gap-2">
      <Skeleton className="h-10 w-full rounded-md" />
      <Skeleton className="h-10 w-full rounded-md" />
      <Skeleton className="h-10 w-full rounded-md" />
    </div>
  )
}

export function Failed({ what }: { what: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>{what}을(를) 불러오지 못했어요.</AlertDescription>
    </Alert>
  )
}

/** An empty list is one quiet row, not a block of its own. */
export const Nothing = ({ children }: { children: ReactNode }) => (
  <p className="border-y px-2 py-2.5 text-[13px] text-ink-2">{children}</p>
)

/** Long lists show their first few; the rest come on request, this many at a time. */
export const MORE = 20

export function More({ total, shown, onMore }: { total: number; shown: number; onMore: () => void }) {
  if (total <= shown) return null
  return (
    <Button variant="outline" size="sm" className="mt-1 self-start" onClick={onMore}>
      {Math.min(MORE, total - shown)}개 더 보기 (모두 {total}개)
    </Button>
  )
}
