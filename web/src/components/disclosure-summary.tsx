import { cn } from 'cn'
import { ChevronDownIcon } from 'lucide-react'
import type { ReactNode } from 'react'

/** The line that opens a `<details>`, with our chevron instead of the browser's triangle. */
export function DisclosureSummary({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <summary className={cn('flex min-h-10 w-fit cursor-pointer list-none items-center gap-1.5 rounded-md outline-none focus-visible:shadow-(--ring) [&::-webkit-details-marker]:hidden', className)}>
      <ChevronDownIcon aria-hidden="true" className="size-3.5 shrink-0 -rotate-90 [details[open]>summary>&]:rotate-0" />
      <span className="min-w-0">{children}</span>
    </summary>
  )
}
