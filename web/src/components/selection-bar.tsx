import { Children, createContext, use, useEffect, useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { useRouterState } from '@tanstack/react-router'
import { cn } from 'cn'
import { ChevronDownIcon, XIcon, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useSidebar } from '@/components/ui/sidebar'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { clearPicks, enterScope, getPicked, selectAllIds, setPicked, visibleRowIds } from '@/lib/selection'

/**
 * Noon's SelectionBar for WorkPass: how many are picked, what can be done to them, and 선택 해제
 * (Esc). It floats as a solid pill at the bottom of the main column, rises in when the first row is
 * picked and sinks away when the last one goes. In a narrow column three or more actions drop to icons;
 * the tooltips still name each one with its key.
 */

/**
 * Where the bar drops to icons. Tailwind needs the class names written out, so both widths are spelled
 * here: 560px for a short bar, 860px for a full one (many actions).
 */
const NARROW = {
  short: { hide: '@max-[560px]:hidden', show: '@max-[560px]:block', icon: '@max-[560px]:w-[30px] @max-[560px]:px-0', clear: '@max-[560px]:w-[30px] @max-[560px]:justify-center @max-[560px]:px-0', bar: '@max-[560px]:gap-1.5 @max-[560px]:pl-3.5' },
  /** Inside a sheet or a dialog (SelectionFooter): the panel is narrow to begin with, so only a really small one drops the words. */
  panel: { hide: '@max-[380px]:hidden', show: '@max-[380px]:block', icon: '@max-[380px]:w-[30px] @max-[380px]:px-0', clear: '@max-[380px]:w-[30px] @max-[380px]:justify-center @max-[380px]:px-0', bar: '@max-[380px]:gap-1.5 @max-[380px]:pl-3.5' },
  full: { hide: '@max-[860px]:hidden', show: '@max-[860px]:block', icon: '@max-[860px]:w-[30px] @max-[860px]:px-0', clear: '@max-[860px]:w-[30px] @max-[860px]:justify-center @max-[860px]:px-0', bar: '@max-[860px]:gap-1.5 @max-[860px]:pl-3.5' },
}
/** One or two actions have room for their words even on a phone: only the narrowest screens drop them. */
const FEW = { hide: '@max-[300px]:hidden', show: '@max-[300px]:block', icon: '@max-[300px]:w-[30px] @max-[300px]:px-0' }
const BarWidth = createContext(NARROW.short)
const InPanel = createContext(false)

const isApple = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)

/** A key typed into a field, or meant for something modal on top, is not the page's. */
function keyIsForPage(event: KeyboardEvent): boolean {
  const target = event.target instanceof Element ? event.target : null
  if (target?.closest('input, textarea, select, [contenteditable="true"], [role="combobox"]')) return false
  if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"], [role="listbox"]')) return false
  return true
}

export function SelectionBar({
  count,
  unit = '개',
  label,
  full = false,
  onClear,
  children,
  className,
  ...rest
}: Omit<ComponentProps<'div'>, 'children'> & {
  count: number
  /** 개, 명, 건: what the count is counted in. */
  unit?: string
  /** What the toolbar acts on, for screen readers (`고른 사용자`). */
  label: string
  /** Many actions: drops to icons sooner when the column is narrow. */
  full?: boolean
  onClear: () => void
  children: ReactNode
}) {
  const narrow = use(InPanel) ? NARROW.panel : full ? NARROW.full : NARROW.short
  const actions = !full && Children.toArray(children).length <= 2 ? { ...narrow, ...FEW } : narrow
  return (
    <BarWidth value={actions}>
      <div
        role="toolbar"
        aria-label={label}
        className={cn(
          'pointer-events-auto flex max-w-full flex-nowrap items-center gap-2.5 rounded-full bg-surface py-1.5 pr-1.5 pl-4 shadow-(--shadow-md)',
          narrow.bar,
          className,
        )}
        {...rest}
      >
        <span className="shrink-0 text-[13px] whitespace-nowrap text-ink-2 tabular-nums" aria-live="polite">
          <strong className="font-semibold text-ink">{count}</strong>
          {unit} 선택
        </span>
        <span className="inline-flex flex-nowrap gap-1.5">{children}</span>
        <button
          type="button"
          onClick={onClear}
          aria-label="선택 해제"
          className={cn(
            'ml-auto inline-flex h-[30px] shrink-0 items-center gap-1.5 rounded-full px-2.5 text-xs whitespace-nowrap text-ink-2 outline-none transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 hover:text-ink focus-visible:shadow-(--focus-ring)',
            narrow.clear,
          )}
        >
          <span className={narrow.hide}>선택 해제</span>
          <kbd className={cn('inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-[5px] border bg-surface-2 px-1 font-sans text-[11px] text-ink-2 [@media(hover:none)]:hidden', narrow.hide)}>Esc</kbd>
          <XIcon className={cn('hidden size-3.5 [@media(hover:none)]:block', narrow.show)} />
        </button>
      </div>
    </BarWidth>
  )
}

export type BarButtonProps = {
  icon: LucideIcon
  /** The word on the button (`비활성화`); hidden where it does not fit. */
  label: string
  /** The full name, for the tooltip and screen readers, when `label` is short. */
  name?: string
  /** Its key: shown in the tooltip, and pressing it (outside fields) runs the action. */
  hotkey?: { key: string; label: string }
  /** A short line in the tooltip: why it is off, or that it acts on some of them only. */
  note?: string | null
  danger?: boolean
  disabled?: boolean
  /** A menu button: the <DropdownMenuContent> it opens. The button gets a caret and a pressed look while it is open. */
  menu?: ReactNode
  onClick?: () => void
}

/** One action of the bar. Its tooltip teaches the key; where the words do not fit it is the icon alone. */
export function BarButton({ icon: Icon, label, name, hotkey, note, danger = false, disabled = false, menu, onClick }: BarButtonProps) {
  const narrow = use(BarWidth)
  const button = useRef<HTMLButtonElement | null>(null)
  const [open, setOpen] = useState(false)

  useEffect(() => {
    if (!hotkey || disabled) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== hotkey.key || event.metaKey || event.ctrlKey || event.altKey || !keyIsForPage(event)) return
      event.preventDefault()
      button.current?.click()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [hotkey, disabled])

  let control: ReactNode = (
    <Button
      ref={button}
      type="button"
      variant={danger ? 'destructive-ghost' : 'outline'}
      size="sm"
      aria-label={name ?? label}
      data-active={open ? 'true' : undefined}
      disabled={disabled}
      onClick={menu ? undefined : onClick}
      className={cn('whitespace-nowrap data-[active=true]:bg-surface-2', narrow.icon)}
    >
      <Icon />
      <span className={narrow.hide}>{label}</span>
      {menu ? <ChevronDownIcon className={cn('-ml-0.5 size-3.5! text-ink-3', narrow.hide)} /> : null}
    </Button>
  )
  if (menu) control = <DropdownMenuTrigger asChild>{control}</DropdownMenuTrigger>
  const tip = (
    <Tooltip open={open ? false : undefined}>
      <TooltipTrigger asChild>{control}</TooltipTrigger>
      <TooltipContent side="top">
        <span className="flex flex-col gap-0.5">
          <span>{name ?? label}</span>
          {note ? <span className="font-normal opacity-75">{note}</span> : null}
        </span>
        {hotkey && !disabled ? <kbd className="inline-flex items-center justify-center rounded-[5px] font-sans text-[11px]">{hotkey.label}</kbd> : null}
      </TooltipContent>
    </Tooltip>
  )
  if (!menu) return tip
  return (
    <DropdownMenu open={open} onOpenChange={setOpen}>
      {tip}
      {menu}
    </DropdownMenu>
  )
}

/** The Delete key on a Mac keyboard is Backspace. */
export const DELETE_KEY = { key: isApple() ? 'Backspace' : 'Delete', label: isApple() ? '⌫' : 'Del' }

const EXIT_MS = 180

/**
 * Pins the bar to the bottom of the main column (beside the sidebar), with room under the list so it
 * never hides the last rows. It rises in on the first pick and sinks away after the last; while it is
 * up, `body[data-dock]` lifts the toasts above it.
 */
export function SelectionDock({ count, children }: { count: number; children: ReactNode }) {
  const { isMobile, state } = useSidebar()
  const [shown, setShown] = useState<ReactNode>(null)
  const [leaving, setLeaving] = useState(false)
  const last = useRef<ReactNode>(null)

  useEffect(() => {
    if (count > 0) {
      last.current = children
      setShown(children)
      setLeaving(false)
      return
    }
    if (!last.current) return
    setLeaving(true)
    const timer = window.setTimeout(() => {
      last.current = null
      setShown(null)
      setLeaving(false)
    }, EXIT_MS)
    return () => window.clearTimeout(timer)
  }, [count, children])

  const up = shown !== null && !leaving
  useEffect(() => {
    if (!up) return
    document.body.dataset.dock = 'true'
    return () => {
      delete document.body.dataset.dock
    }
  }, [up])

  if (shown === null) return null
  return (
    <>
      <div className="h-[88px] shrink-0" aria-hidden="true" />
      <div
        className="@container pointer-events-none fixed right-0 bottom-5 z-30 flex justify-center px-4 transition-[left] duration-(--dur) ease-noon max-md:bottom-4"
        style={{ left: isMobile ? 0 : state === 'expanded' ? 'var(--sidebar-width)' : 'var(--sidebar-width-icon)' }}
      >
        <div data-leaving={leaving || undefined} className="selection-dock flex max-w-full justify-center">
          {shown}
        </div>
      </div>
    </>
  )
}

/**
 * The page-wide keys for picks: Esc lets them go, ⌘A/Ctrl+A picks every row of the list, and
 * Shift+↑/↓ grows the pick from the focused row. Picks also go when the page changes.
 */
export function SelectionKeys() {
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  useEffect(() => {
    clearPicks()
  }, [pathname])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!keyIsForPage(event)) return
      if (event.key === 'Escape' && getPicked().size) {
        event.preventDefault()
        clearPicks()
        return
      }
      if ((event.metaKey || event.ctrlKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === 'a') {
        const ids = selectAllIds()
        if (!ids.length || !visibleRowIds().length) return
        event.preventDefault()
        window.getSelection()?.removeAllRanges()
        // The picks belong to that list from here on, so a ⌘-click in it adds to them.
        enterScope(document.querySelector(`[data-pick-row="${CSS.escape(ids[0]!)}"]`))
        setPicked(ids)
      }
    }
    // Capture: this runs before a dialog or menu handles the same Esc and closes, so it can tell one was open.
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [])
  return null
}

/**
 * Runs one request per picked item, a few at a time, and says how it went in one toast:
 * everything done, some failed, or none.
 */
export async function runBulk<T>(
  items: readonly T[],
  run: (item: T) => Promise<unknown>,
  copy: { done: (n: number) => string; partial?: (done: number, failed: number) => string; failed?: string },
  /** Puts back what was done, from the toast's 되돌리기 (as Obelisk's bulk actions do). */
  undo?: (done: T[]) => Promise<unknown>,
): Promise<{ done: T[]; failed: T[] }> {
  const done: T[] = []
  const failed: T[] = []
  const queue = [...items]
  const worker = async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) {
      try {
        await run(item)
        done.push(item)
      } catch {
        failed.push(item)
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(4, items.length) }, worker))
  const action =
    undo && done.length
      ? {
          label: '되돌리기',
          onClick: () => {
            void undo(done).then(
              () => toast.success('되돌렸어요.'),
              () => toast.error('되돌리지 못했어요.'),
            )
          },
        }
      : undefined
  if (!failed.length) toast.success(copy.done(done.length), { action })
  else if (done.length) toast.warning(copy.partial?.(done.length, failed.length) ?? `${done.length}개는 처리했지만 ${failed.length}개는 처리하지 못했어요.`, { action })
  else toast.error(copy.failed ?? '처리하지 못했어요.')
  return { done, failed }
}

/**
 * The same bar for a list inside a sheet or a dialog, where the page's dock would sit under the
 * overlay: it floats over the end of the scroll area, above the dialog's buttons. Render it right before them.
 */
export function SelectionFooter({ count, children }: { count: number; children: ReactNode }) {
  if (!count) return null
  return (
    <div className="@container pointer-events-none sticky bottom-12 z-10 flex justify-center px-2">
      <div className="selection-dock flex max-w-full justify-center">
        <InPanel value>{children}</InPanel>
      </div>
    </div>
  )
}
