import { Link } from '@tanstack/react-router'
import { ChevronRightIcon, MoreHorizontalIcon, type LucideIcon } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from 'cn'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'

/** The security page's lists: one bordered box, a row per thing, what belongs to a row under it. */
export function Rows({ className, ...props }: ComponentProps<'ul'>) {
  return <ul className={cn('flex flex-col divide-y overflow-hidden rounded-lg border', className)} {...props} />
}

/** Buttons in a row are 40px high on a phone. */
export const ROW_BUTTON = 'max-md:min-h-10'

export function Row({
  icon: Icon,
  title,
  hint,
  actions,
  children,
}: {
  icon: LucideIcon
  title: ReactNode
  hint?: ReactNode
  actions?: ReactNode
  children?: ReactNode
}) {
  return (
    <li className="flex flex-col">
      <div className="flex items-center gap-3 px-4 py-3">
        <Icon aria-hidden="true" className="size-4 shrink-0 text-ink-2" />
        <div className="flex min-w-0 flex-1 flex-col">
          <span className="text-sm font-medium text-ink">{title}</span>
          {hint ? <span className="text-[13px] break-keep text-ink-2">{hint}</span> : null}
        </div>
        {actions ? <div className="flex shrink-0 items-center gap-1">{actions}</div> : null}
      </div>
      {children}
    </li>
  )
}

/** A row that opens a page: the whole of it is the link. `count` stands before the arrow. */
export function LinkRow({ icon: Icon, tone, title, hint, count, to = '/security', search = {} }: { icon?: LucideIcon; tone?: 'danger'; title: ReactNode; hint?: ReactNode; count?: ReactNode; to?: string; search?: Record<string, string> }) {
  return (
    <li>
      <Link
        to={to}
        search={search as never}
        className="flex min-h-13 items-center gap-3 px-4 py-3 outline-none hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color)"
      >
        {Icon ? <Icon aria-hidden="true" className={cn('size-4 shrink-0', tone === 'danger' ? 'text-danger-text' : 'text-ink-2')} /> : null}
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="flex flex-wrap items-center gap-x-2 text-sm font-medium wrap-anywhere text-ink">{title}</span>
          {hint ? <span className="text-[13px] break-keep wrap-anywhere text-ink-2">{hint}</span> : null}
        </span>
        {count !== undefined ? <span className="shrink-0 text-[13px] text-ink-3 tabular-nums">{count}</span> : null}
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
      </Link>
    </li>
  )
}

/** One of the things registered for a method, on that method's page: a passkey, a token, a device. */
export function SubRow({ title, hint, actions }: { title: ReactNode; hint?: ReactNode; actions?: ReactNode }) {
  return (
    <li className="flex min-h-13 items-center gap-3 py-2.5 pr-3 pl-4">
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="text-sm font-medium wrap-anywhere text-ink">{title}</span>
        {hint ? <span className="text-[13px] break-keep text-ink-2">{hint}</span> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-1">{actions}</div> : null}
    </li>
  )
}

/** The actions that are not the row's own, behind "⋯", each in words. */
export function RowMenu({ label, disabled, children }: { label: string; disabled?: boolean; children: ReactNode }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" className="max-md:size-10" aria-label={`${label} 더보기`} disabled={disabled}>
          <MoreHorizontalIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">{children}</DropdownMenuContent>
    </DropdownMenu>
  )
}
