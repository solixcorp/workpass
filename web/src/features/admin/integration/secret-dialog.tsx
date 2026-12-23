import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { CopyField } from './parts'

/** A newly issued client secret, shown once. */
export function SecretDialog({ clientId, secret, onClose }: { clientId: string; secret: string | null; onClose: () => void }) {
  return (
    <Dialog open={secret !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>클라이언트 비밀키를 저장하세요</DialogTitle>
          <DialogDescription>이 키는 지금만 볼 수 있어요. 닫으면 다시 볼 수 없고, 잃어버리면 새로 발급해야 해요.</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium text-ink">클라이언트 ID</span>
            <CopyField label="클라이언트 ID" value={clientId} />
          </div>
          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium text-ink">클라이언트 비밀키</span>
            <CopyField label="클라이언트 비밀키" value={secret ?? ''} />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={onClose}>저장했어요</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
