import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ROW_BUTTON } from './row'

/** A list that could not be read, and the way to try again. */
export function DevicesError({ query, children }: { query: { isFetching: boolean; refetch: () => unknown }; children: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        {children}
        <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={query.isFetching} onClick={() => void query.refetch()}>
          다시 불러오기
        </Button>
      </AlertDescription>
    </Alert>
  )
}
