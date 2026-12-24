import { MoreHorizontalIcon, type LucideIcon } from 'lucide-react'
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

/** One thing that belongs to a method: a passkey, a token, a device. Indented under its row. */
export function SubRow({ title, hint, actions }: { title: ReactNode; hint?: ReactNode; actions?: ReactNode }) {
  return (
    <li className="flex items-center gap-3 py-1.5 pr-4 pl-11">
      <div className="flex min-w-0 flex-1 flex-col py-0.5">
        <span className="text-[13px] wrap-anywhere text-ink">{title}</span>
        {hint ? <span className="text-[13px] break-keep text-ink-3">{hint}</span> : null}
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
