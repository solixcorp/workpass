import { Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

export const TURN_OFF_FIRST = '먼저 꺼야 삭제할 수 있어요.'

/**
 * Deletes one app. While the app is on it does nothing but say why, and stays reachable by pointer, touch and
 * keyboard for that: Noon's button takes the pointer away from anything `aria-disabled`, so it is given back.
 */
export function DeleteButton({ label, on, disabled, onClick }: { label: string; on: boolean; disabled?: boolean; onClick: () => void }) {
  const button = (
    <Button
      type="button"
      variant="destructive-ghost"
      size="icon-sm"
      aria-label={label}
      aria-disabled={on ? true : undefined}
      disabled={disabled}
      className={on ? 'pointer-events-auto! cursor-not-allowed opacity-50' : undefined}
      onClick={() => (on ? toast.info(TURN_OFF_FIRST) : onClick())}
    >
      <Trash2Icon />
    </Button>
  )
  if (!on) return button
  return (
    <Tooltip>
      <TooltipTrigger asChild>{button}</TooltipTrigger>
      <TooltipContent>{TURN_OFF_FIRST}</TooltipContent>
    </Tooltip>
  )
}
