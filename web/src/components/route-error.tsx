import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'

/**
 * A screen that broke while drawing or loading. It stands wherever the screen stood, inside the console or on
 * its own, and shows nothing of the error itself.
 */
export function RouteError() {
  return (
    <Empty role="alert" className="min-h-[60svh]">
      <EmptyHeader>
        <EmptyTitle>화면을 표시하지 못했어요</EmptyTitle>
        <EmptyDescription>새로고침해 보세요. 계속 같은 화면이 나오면 관리자에게 알려 주세요.</EmptyDescription>
      </EmptyHeader>
      <Button type="button" variant="outline" onClick={() => window.location.reload()}>
        새로고침
      </Button>
    </Empty>
  )
}
