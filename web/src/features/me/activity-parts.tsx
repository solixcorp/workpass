import { CheckIcon, XIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from 'cn'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import type { Mark } from './activity'

/** What the list, an activity's own page and the security page show alike. */

const MARKS: Record<Mark, { label: string; variant: BadgeVariant }> = {
  failed: { label: '실패', variant: 'warning' },
  reported: { label: '신고함', variant: 'destructive' },
  confirmed: { label: '확인함', variant: 'outline' },
}

export function ActivityBadges({ marks }: { marks: readonly Mark[] }) {
  return marks.map((mark) => (
    <Badge key={mark} variant={MARKS[mark].variant}>
      {MARKS[mark].label}
    </Badge>
  ))
}

export function ActivityError({ query }: { query: { isFetching: boolean; refetch: () => unknown } }) {
  return (
    <Alert variant="destructive">
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        활동을 불러오지 못했어요.
        <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
          다시 불러오기
        </Button>
      </AlertDescription>
    </Alert>
  )
}

/** Their recorded answer, in the colour and with the sign of the button that gave it. */
export function Answer({ yes, children }: { yes: boolean; children: ReactNode }) {
  const Icon = yes ? CheckIcon : XIcon
  return (
    <p className="flex items-start gap-2.5 text-sm leading-6 font-medium break-keep text-ink">
      <span aria-hidden="true" className={cn('flex size-6 shrink-0 items-center justify-center rounded-full', yes ? 'bg-ok-soft text-ok-text' : 'bg-danger-soft text-danger-text')}>
        <Icon className="size-3.5" />
      </span>
      {children}
    </p>
  )
}
