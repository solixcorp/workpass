import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import type { Mark } from './activity'

/** What the list, an activity's own page and the security page show alike. */

const MARKS: Record<Mark, { label: string; variant: BadgeVariant }> = {
  failed: { label: '실패', variant: 'destructive' },
  here: { label: '이 기기', variant: 'secondary' },
  new: { label: '새 기기', variant: 'info' },
  reported: { label: '신고함', variant: 'outline' },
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
