import { Badge } from '@/components/ui/badge'

export type RunStatus = 'succeeded' | 'failed' | 'skipped' | 'denied'

const STATUS = {
  succeeded: { label: '성공', variant: 'success' },
  failed: { label: '실패', variant: 'destructive' },
  skipped: { label: '건너뜀', variant: 'outline' },
  denied: { label: '거부', variant: 'warning' },
} as const

export function StatusBadge({ status }: { status: RunStatus }) {
  return <Badge variant={STATUS[status].variant}>{STATUS[status].label}</Badge>
}
