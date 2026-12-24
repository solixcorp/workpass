import { Trash2Icon } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { CopyField } from '@/features/admin/integration/parts'

/** What a section is for, with its main action on the right. `page` when the section is the page, so this is its title. */
export function SectionHeading({ title, description, action, page = false }: { title: string; description: ReactNode; action?: ReactNode; page?: boolean }) {
  if (page) return <PageHeader className="pt-0 pb-2" title={title} description={description} actions={action} />
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
      <div className="flex max-w-2xl flex-[1_1_260px] flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
        <p className="text-[13px] text-pretty text-ink-2">{description}</p>
      </div>
      {action}
    </div>
  )
}

/** A list that is loading, failed or empty, or else its rows. */
export function ListState({
  query,
  failed,
  empty,
  emptyTitle,
  emptyDescription,
  emptyAction,
  children,
}: {
  query: { isPending: boolean; isFetching: boolean; error: unknown; refetch: () => unknown }
  failed: string
  empty: boolean
  emptyTitle: string
  emptyDescription: string
  emptyAction?: ReactNode
  children: ReactNode
}) {
  if (query.isPending) {
    return (
      <div className="flex flex-col gap-2">
        {Array.from({ length: 3 }, (_, index) => (
          <Skeleton key={index} className="h-12 rounded-md" />
        ))}
      </div>
    )
  }
  if (query.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
          {failed}
          <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
            다시 불러오기
          </Button>
        </AlertDescription>
      </Alert>
    )
  }
  if (empty) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3 rounded-lg border px-4 py-3">
        <p className="flex-[1_1_240px] text-[13px] text-pretty text-ink-2">
          <span className="font-medium text-ink">{emptyTitle}.</span> {emptyDescription}
        </p>
        {emptyAction}
      </div>
    )
  }
  return children
}

/** What only setting up needs: open once there is something to connect, folded before that. */
export function SetupFold({ title, open, children }: { title: string; open: boolean; children: ReactNode }) {
  return (
    <details open={open}>
      <summary className="w-fit cursor-pointer rounded-md py-2 text-[13px] font-medium text-ink outline-none focus-visible:shadow-(--focus-ring)">{title}</summary>
      <div className="flex flex-col gap-3 pt-2">{children}</div>
    </details>
  )
}

/**
 * The delete button of a row. While `blocked` says why it may not be deleted yet it stays reachable by pointer,
 * keyboard and touch (the button style would otherwise stop the pointer), so the reason can be read.
 */
export function DeleteButton({ label, blocked, disabled, onClick }: { label: string; blocked?: string | null; disabled?: boolean; onClick: () => void }) {
  const button = (
    <Button
      variant="destructive-ghost"
      size="icon-sm"
      aria-label={label}
      aria-disabled={blocked ? true : undefined}
      disabled={disabled}
      className={blocked ? 'pointer-events-auto! cursor-not-allowed' : undefined}
      onClick={() => (blocked ? toast.info(blocked) : onClick())}
    >
      <Trash2Icon />
    </Button>
  )
  if (!blocked) return button
  return (
    <Tooltip>
      <TooltipTrigger asChild>{button}</TooltipTrigger>
      <TooltipContent>{blocked}</TooltipContent>
    </Tooltip>
  )
}

/** Why a form was not saved. A long dialog scrolls, so it brings itself into view. */
export function FormFailure({ message }: { message: string | null }) {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (message) box.current?.scrollIntoView({ block: 'nearest' })
  }, [message])
  if (!message) return null
  return (
    <Alert ref={box} variant="destructive" className="scroll-my-6">
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  )
}

export const TURN_OFF_FIRST = '먼저 꺼야 삭제할 수 있어요.'

/** Values to carry over to another system. With `once` the dialog holds a secret that is never shown again. */
export function ConnectDialog({
  title,
  description,
  once = false,
  fields,
  onClose,
  children,
}: {
  title: string
  description: string
  once?: boolean
  fields: Array<{ label: string; value: string; hint?: string }>
  onClose: () => void
  children?: ReactNode
}) {
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      {/* A stray click beside the dialog must not lose a value that cannot be shown again. */}
      <DialogContent onInteractOutside={(event) => once && event.preventDefault()}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="flex min-w-0 flex-col gap-4">
          {fields.map((field) => (
            <Field key={field.label}>
              <FieldLabel asChild>
                <span>{field.label}</span>
              </FieldLabel>
              <CopyField label={field.label} value={field.value} />
              {field.hint ? <FieldDescription>{field.hint}</FieldDescription> : null}
            </Field>
          ))}
          {children}
        </div>
        <DialogFooter>
          <Button onClick={onClose}>{once ? '저장했어요' : '닫기'}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
