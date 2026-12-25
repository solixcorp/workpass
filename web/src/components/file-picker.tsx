import { cn } from 'cn'
import { useId, useState, type ChangeEventHandler, type DragEvent, type ReactNode } from 'react'
import { buttonVariants, type ButtonVariant } from '@/components/ui/button'

type FilePickerProps = {
  /** The words on the button, such as 사진 고르기. They are also the input's accessible name. */
  action: ReactNode
  accept: string
  onChange: ChangeEventHandler<HTMLInputElement>
  disabled?: boolean
  invalid?: boolean
  /** The chosen file, shown beside the button. */
  fileName?: string | null
  /** A line about what can be chosen. Leave out where the row around the picker already says it. */
  hint?: ReactNode
  /** Ids of words elsewhere on the page that describe the input: the row's description, its error. */
  describedBy?: string
  /** `zone` is a large area that stands alone; `button` sits in a row. */
  variant?: 'button' | 'zone'
  /** Drawn above the button of a `zone`, or before the words of a `button`. */
  icon?: ReactNode
  buttonVariant?: ButtonVariant
  className?: string
}

const carriesFiles = (event: DragEvent) => event.dataTransfer.types.includes('Files')

/**
 * The one way to choose a file. A real file input lies under the button, so the keyboard and a screen reader
 * use it as they would any other; only the browser's own English "Choose File" is not drawn. A dropped file
 * goes into the input and arrives at `onChange` exactly as a chosen one does.
 */
export function FilePicker({ action, accept, onChange, disabled, invalid, fileName, hint, describedBy, variant = 'button', icon, buttonVariant = 'outline', className }: FilePickerProps) {
  const id = useId()
  const [over, setOver] = useState(false)
  const zone = variant === 'zone'
  const described = [hint ? `${id}-hint` : null, fileName ? `${id}-file` : null, describedBy].filter(Boolean).join(' ') || undefined

  const drop = {
    onDragOver: (event: DragEvent) => {
      if (!carriesFiles(event)) return
      // Also while disabled: otherwise the browser leaves the page to open the file.
      event.preventDefault()
      event.dataTransfer.dropEffect = disabled ? 'none' : 'copy'
      setOver(!disabled)
    },
    onDragLeave: (event: DragEvent) => {
      if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setOver(false)
    },
    onDrop: (event: DragEvent) => {
      if (!carriesFiles(event)) return
      event.preventDefault()
      setOver(false)
      const input = event.currentTarget.querySelector<HTMLInputElement>('input[type=file]')
      if (!input || disabled || !event.dataTransfer.files.length) return
      input.files = event.dataTransfer.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    },
  }

  const input = (
    <input
      type="file"
      className="sr-only"
      accept={accept}
      disabled={disabled}
      aria-invalid={invalid || undefined}
      aria-labelledby={`${id}-action`}
      aria-describedby={described}
      onChange={onChange}
    />
  )
  const name = fileName ? (
    <span id={`${id}-file`} title={fileName} className={cn('min-w-0 truncate text-[13px] text-ink-2', zone ? 'max-w-full' : 'flex-1 basis-32')}>
      {fileName}
    </span>
  ) : null

  if (zone) {
    return (
      <div className={cn('flex min-w-0 flex-col gap-2', className)} {...drop}>
        <label
          className={cn(
            'relative flex min-w-0 cursor-pointer flex-col items-center gap-3 rounded-lg border border-dashed border-border-strong px-4 py-8 text-center transition-colors hover:bg-tint',
            'has-[input:focus-visible]:border-(--ring-color) has-[input:focus-visible]:shadow-(--ring)',
            'has-[input:disabled]:cursor-default has-[input:disabled]:hover:bg-transparent',
            over && 'border-(--ring-color) bg-tint',
            invalid && 'border-danger',
          )}
        >
          {input}
          {icon ? (
            <span aria-hidden="true" className="grid size-14 place-items-center rounded-full bg-surface-2 text-ink-2 [&_svg]:size-6">
              {icon}
            </span>
          ) : null}
          <span id={`${id}-action`} className={buttonVariants({ variant: buttonVariant, className: cn('pointer-events-none min-h-10', disabled && 'opacity-50') })}>
            {action}
          </span>
          {name ?? <span className="text-[13px] text-ink-2 pointer-coarse:hidden">또는 여기에 끌어다 놓으세요</span>}
        </label>
        {hint ? (
          <p id={`${id}-hint`} className="text-center text-xs leading-[1.55] text-balance break-keep text-ink-3">
            {hint}
          </p>
        ) : null}
      </div>
    )
  }

  return (
    <div className={cn('flex min-w-0 flex-col gap-1', className)} {...drop}>
      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        <label
          className={buttonVariants({
            variant: buttonVariant,
            size: 'sm',
            className: cn(
              'relative min-h-10 shrink-0 cursor-pointer',
              'has-[input:focus-visible]:border-(--ring-color) has-[input:focus-visible]:shadow-(--ring)',
              'has-[input:disabled]:pointer-events-none has-[input:disabled]:opacity-50',
              over && 'border-(--ring-color) bg-tint',
              invalid && 'border-danger',
            ),
          })}
        >
          {input}
          {icon}
          <span id={`${id}-action`}>{action}</span>
        </label>
        {name}
      </div>
      {hint ? (
        <p id={`${id}-hint`} className="text-xs leading-[1.55] text-ink-3">
          {hint}
        </p>
      ) : null}
    </div>
  )
}
