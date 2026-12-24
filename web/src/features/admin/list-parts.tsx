import { MoreHorizontalIcon, SearchIcon, XIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ComponentProps, type MouseEvent, type ReactNode } from 'react'
import { cn } from 'cn'
import { PickCheckbox, usePickRow } from '@/components/pick'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'
import { TableCell, TableRow } from '@/components/ui/table'
import { authClient } from '@/lib/auth-client'
import { formatDateTime, formatDay } from '@/lib/format'
import { getPicked } from '@/lib/selection'
import { userSearchFields } from './list-logic'

/**
 * The one row pattern of the administrator's lists: the row opens the item, a "⋯" menu with words holds the
 * rest. The name inside the row stays a link or a button, which is how a keyboard opens it.
 */

const CONTROLS = 'a, button, input, textarea, select, label, [role="checkbox"], [role="switch"], [role="menuitem"], [role="combobox"], [data-selectable]'

/** A plain click on an empty part of a row: not on a control, not in a menu or dialog it opened, not a text selection. */
function opens(event: MouseEvent<HTMLElement>): boolean {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false
  const target = event.target
  // Menus and dialogs rendered from a cell live elsewhere in the page, though React passes their clicks here.
  if (!(target instanceof Element) || !event.currentTarget.contains(target) || target.closest(CONTROLS)) return false
  return !window.getSelection()?.toString()
}

type RowProps = Omit<ComponentProps<typeof TableRow>, 'id' | 'onClick'> & { onOpen: () => void }

function Pickable({ id, label, onOpen, className, children, ...rest }: RowProps & { id: string; label: string }) {
  const pick = usePickRow(id)
  return (
    <TableRow
      {...rest}
      {...pick}
      className={cn('pick-row cursor-pointer', className)}
      onClick={(event) => {
        // Once something is picked, a click adds to the picks instead.
        const picking = getPicked().size > 0
        pick.onClick(event)
        if (!picking && opens(event)) onOpen()
      }}
    >
      <TableCell data-pick-cell="" className="w-10 pr-0">
        <PickCheckbox id={id} label={label} />
      </TableCell>
      {children}
    </TableRow>
  )
}

/** A table row that opens its item; with `pickable` it also has the checkbox of the bulk actions. */
export function OpenRow({ pickable, id, label, onOpen, className, children, ...rest }: RowProps & { pickable: boolean; id: string; label: string }) {
  if (pickable) {
    return (
      <Pickable {...rest} id={id} label={label} onOpen={onOpen} className={className}>
        {children}
      </Pickable>
    )
  }
  return (
    <TableRow {...rest} className={cn('cursor-pointer', className)} onClick={(event) => opens(event) && onOpen()}>
      {children}
    </TableRow>
  )
}

/** The "⋯" of a row, with everything that is not the row's own click. */
export function RowMenu({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" className="max-md:size-10" aria-label={`${label} 더 보기`}>
          <MoreHorizontalIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className={cn('w-56', className)}>
        {children}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** The day in a list; the exact time is in the tooltip. */
export function Day({ value, className }: { value: string | number | Date | null | undefined; className?: string }) {
  return (
    <span className={cn('whitespace-nowrap tabular-nums', className)} title={formatDateTime(value)}>
      {formatDay(value)}
    </span>
  )
}

export function useDebounced(value: string, delay = 250): string {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delay)
    return () => clearTimeout(timer)
  }, [value, delay])
  return settled
}

/**
 * A search that filters as you type. `onSearch` gets the trimmed text once the typing pauses, and at once on
 * Enter or when cleared; `value` is what is applied now, so the back button shows in the field too.
 */
export function SearchField({ label, value, onSearch, className }: { label: string; value: string; onSearch: (text: string) => void; className?: string }) {
  const [text, setText] = useState(value)
  const sent = useRef(value)
  const apply = (next: string) => {
    const trimmed = next.trim()
    if (trimmed === sent.current) return
    sent.current = trimmed
    onSearch(trimmed)
  }
  const settled = useDebounced(text)
  useEffect(() => {
    // Only what has been typed since: a value from outside must not be overwritten by an older pause.
    if (settled === text) apply(settled)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- apply is new every render; the pause is what counts
  }, [settled])
  useEffect(() => {
    if (value === sent.current) return
    sent.current = value
    setText(value)
  }, [value])
  return (
    <InputGroup className={cn('w-full sm:max-w-sm', className)}>
      <InputGroupAddon>
        <SearchIcon />
      </InputGroupAddon>
      <InputGroupInput
        aria-label={label}
        placeholder={label}
        value={text}
        onChange={(event) => setText(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !event.nativeEvent.isComposing) apply(text)
          else if (event.key === 'Escape' && text) {
            event.preventDefault()
            setText('')
            apply('')
          }
        }}
      />
      {text ? (
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-xs"
            aria-label="검색어 지우기"
            onClick={() => {
              setText('')
              apply('')
            }}
          >
            <XIcon />
          </InputGroupButton>
        </InputGroupAddon>
      ) : null}
    </InputGroup>
  )
}

/**
 * The account list, newest first, searched by name or address (the server takes one field at a time).
 * For the full administrator only, as the list itself is.
 */
export async function findUsers<T>(search: string, limit: number, offset = 0): Promise<{ users: T[]; total: number }> {
  const list = async (field?: 'email' | 'name') => {
    const result = await authClient.admin.listUsers({
      query: {
        limit,
        offset,
        sortBy: 'createdAt',
        sortDirection: 'desc',
        ...(field ? { searchField: field, searchOperator: 'contains' as const, searchValue: search } : {}),
      },
    })
    if (result.error) throw new Error(result.error.message ?? 'Failed to load users')
    return result.data as unknown as { users: T[]; total: number }
  }
  if (!search) return list()
  const [first, second] = userSearchFields(search)
  const found = await list(first)
  return found.total || !second ? found : list(second)
}
