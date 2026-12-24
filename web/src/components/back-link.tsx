import { Link } from '@tanstack/react-router'
import { ChevronLeftIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'

/** The way back from a page to the one it was opened from, named after it. It stands above the page's title. */
export function BackLink({ to, search = {}, children }: { to: string; search?: Record<string, string>; children: string }) {
  return (
    <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2 max-md:min-h-10" asChild>
      <Link to={to} search={search as never}>
        <ChevronLeftIcon data-icon="inline-start" />
        {children}
      </Link>
    </Button>
  )
}
