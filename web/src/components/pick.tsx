import { useEffect, useRef, type ComponentProps, type MouseEvent, type ReactNode } from 'react'
import { cn } from 'cn'
import { Checkbox } from '@/components/ui/checkbox'
import { Item } from '@/components/ui/item'
import { TableCell, TableHead, TableRow } from '@/components/ui/table'
import { enterScope, getPicked, pickRange, setPicked, togglePick, unpick, useIsPicked, usePicked, useSelectAll, visibleRowIds } from '@/lib/selection'

/**
 * Pickable rows for WorkPass's lists (Obelisk's model): ⌘/Ctrl+click picks one in or out,
 * Shift+click takes a range, and once anything is picked a plain click on a row's empty part picks
 * it too, so a few more can be added without a key held. Links, buttons and fields in the row keep
 * working as before. The leading checkbox does the same for touch and keyboard.
 */

/** A click on these belongs to the control, never to the row. */
const CONTROLS = 'a, button, input, textarea, select, label, [role="checkbox"], [role="switch"], [role="menuitem"], [role="combobox"], [data-selectable]'

function rowClick(id: string, event: MouseEvent<HTMLElement>) {
  if (event.defaultPrevented) return
  const target = event.target instanceof Element ? event.target : null
  if (target?.closest(CONTROLS)) return
  const row = event.currentTarget
  if (event.metaKey || event.ctrlKey) {
    event.preventDefault()
    enterScope(row)
    togglePick(id)
  } else if (event.shiftKey) {
    event.preventDefault()
    window.getSelection()?.removeAllRanges()
    enterScope(row)
    pickRange(visibleRowIds(), id)
  } else if (getPicked().size && !window.getSelection()?.toString()) {
    enterScope(row)
    togglePick(id)
  }
}

/** Shift+click would otherwise select the text between the two rows. */
function rowMouseDown(event: MouseEvent<HTMLElement>) {
  const target = event.target instanceof Element ? event.target : null
  if (event.shiftKey && !target?.closest(CONTROLS)) event.preventDefault()
}

/** The props that make any element a pickable row (a card, a list item). */
export function usePickRow(id: string) {
  const picked = useIsPicked(id)
  return {
    'data-pick-row': id,
    'data-picked': picked ? 'true' : undefined,
    'aria-selected': picked,
    onClick: (event: MouseEvent<HTMLElement>) => rowClick(id, event),
    onMouseDown: rowMouseDown,
  } as const
}

/** The leading checkbox: hidden until the row is under the pointer or anything is picked. */
export function PickCheckbox({ id, label, className }: { id: string; label: string; className?: string }) {
  const picked = useIsPicked(id)
  return (
    <Checkbox
      data-pick-box=""
      checked={picked}
      aria-label={`${label} 선택`}
      className={className}
      onClick={(event) => {
        event.preventDefault()
        event.stopPropagation()
        enterScope(event.currentTarget)
        if (event.shiftKey) pickRange(visibleRowIds(), id)
        else togglePick(id)
      }}
    />
  )
}

/** A table row that can be picked; its first cell is the checkbox. */
export function PickRow({ id, label, className, children, ...rest }: ComponentProps<typeof TableRow> & { id: string; label: string }) {
  const pick = usePickRow(id)
  return (
    <TableRow {...rest} {...pick} className={cn('pick-row', className)}>
      <TableCell data-pick-cell="" className="w-10 pr-0">
        <PickCheckbox id={id} label={label} />
      </TableCell>
      {children}
    </TableRow>
  )
}

/** The header cell over the checkboxes: picks every row of the list, or lets them all go. */
export function PickAllHead({ ids, label = '모두 선택' }: { ids: readonly string[]; label?: string }) {
  const picked = usePicked()
  const count = ids.filter((id) => picked.has(id)).length
  const all = ids.length > 0 && count === ids.length
  return (
    <TableHead data-pick-cell="" className="w-10 pr-0">
      <Checkbox
        data-pick-box=""
        checked={all ? true : count ? 'indeterminate' : false}
        disabled={!ids.length}
        aria-label={label}
        onClick={(event) => {
          event.preventDefault()
          enterScope(event.currentTarget)
          const current = getPicked()
          if (all) setPicked([...current].filter((id) => !ids.includes(id)))
          else setPicked(new Set([...current, ...ids]))
        }}
      />
    </TableHead>
  )
}

/**
 * Lets go of picks whose rows left this list (deleted, filtered away, another page of it). Only ids
 * that were in this list before are dropped, so another list's picks on the same page stay.
 */
export function usePrunePicks(ids: readonly string[] | undefined) {
  const previous = useRef<ReadonlySet<string> | null>(null)
  useEffect(() => {
    if (!ids) return
    const present = new Set(ids)
    const before = previous.current
    previous.current = present
    if (!before) return
    const gone = [...getPicked()].filter((id) => before.has(id) && !present.has(id))
    if (gone.length) unpick(gone)
  }, [ids])
}

/** A card of an Item list that can be picked: the checkbox leads, the card's own buttons keep working. */
export function PickItem({ id, label, children, ...rest }: ComponentProps<typeof Item> & { id: string; label: string }) {
  const pick = usePickRow(id)
  return (
    <Item {...rest} {...pick}>
      <span data-pick-cell="" className="flex shrink-0 self-center">
        <PickCheckbox id={id} label={label} />
      </span>
      {children}
    </Item>
  )
}

/** Keeps a card that cannot be picked lined up with the ones that can. */
export function PickSpacer() {
  return <span aria-hidden="true" className="w-[18px] shrink-0" />
}

/**
 * ⌘A on a page with several lists (each container carries `data-pick-scope`): every row of the list
 * being picked in, or of the first list with rows.
 */
export function useSelectAllOf(lists: readonly (readonly string[])[]) {
  useSelectAll(() => {
    const picked = getPicked()
    const current = lists.find((list) => list.some((id) => picked.has(id))) ?? lists.find((list) => list.length > 0)
    return current ? [...current] : []
  })
}

export type Target = { key: string; label: ReactNode; hint?: ReactNode }

/** Who or what a bulk action reaches, for its confirmation: the first few by name, then how many more. */
export function TargetList({ items, unit = '개' }: { items: readonly Target[]; unit?: string }) {
  const shown = items.slice(0, 5)
  return (
    <span className="flex min-w-0 flex-col gap-0.5">
      {shown.map((item) => (
        <span key={item.key} className="truncate">
          {item.label}
          {item.hint ? <span className="text-ink-3"> {item.hint}</span> : null}
        </span>
      ))}
      {items.length > shown.length ? (
        <span className="text-ink-3">
          외 {items.length - shown.length}
          {unit}
        </span>
      ) : null}
    </span>
  )
}
