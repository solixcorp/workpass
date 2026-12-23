import { useQuery } from '@tanstack/react-query'
import { UserRoundIcon, XIcon } from 'lucide-react'
import { useEffect, useId, useState, type KeyboardEvent } from 'react'
import { cn } from 'cn'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'
import { matchPeople, PEOPLE_LIMIT } from './types'

export type PickedPerson = { id: string; name: string; email: string }

/**
 * Find a person by name or e-mail and pick them. The search over all accounts belongs to the full administrator;
 * for the others `candidates` are the people to choose from.
 */
export function PersonPicker({
  value,
  onChange,
  placeholder = '사용자 찾기',
  candidates,
  exclude = [],
  id,
  className = 'w-52',
}: {
  value: PickedPerson | null
  onChange: (person: PickedPerson | null) => void
  placeholder?: string
  candidates?: readonly PickedPerson[]
  /** People already picked elsewhere on the form. */
  exclude?: readonly string[]
  id?: string
  className?: string
}) {
  const listId = useId()
  const [text, setText] = useState('')
  const [debounced, setDebounced] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)

  useEffect(() => {
    const timer = setTimeout(() => setDebounced(text.trim()), 250)
    return () => clearTimeout(timer)
  }, [text])

  const results = useQuery({
    queryKey: ['admin', 'person-search', debounced],
    enabled: !candidates && open && debounced.length >= 1,
    queryFn: async () => {
      const params = new URLSearchParams({ limit: String(PEOPLE_LIMIT), searchField: debounced.includes('@') ? 'email' : 'name', searchOperator: 'contains', searchValue: debounced })
      return (await apiFetch<{ users: PickedPerson[] }>(`/api/auth/admin/list-users?${params}`)).users
    },
  })
  // Local people are matched as typed; a search waits for the pause in typing.
  const term = candidates ? text.trim() : debounced
  const found = (candidates ? matchPeople(candidates, term) : (results.data ?? [])).filter((person) => !exclude.includes(person.id))
  const shown = open && term !== ''
  const current = Math.min(active, found.length - 1)

  function choose(person: PickedPerson) {
    onChange({ id: person.id, name: person.name, email: person.email })
    setText('')
    setDebounced('')
    setOpen(false)
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (!shown) return
    if (event.key === 'Escape') {
      // Only the list closes, not the dialog around it.
      event.preventDefault()
      event.stopPropagation()
      setOpen(false)
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      if (found.length) setActive((current + (event.key === 'ArrowDown' ? 1 : -1) + found.length) % found.length)
    } else if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
      event.preventDefault()
      const person = found[current]
      if (person) choose(person)
    }
  }

  if (value) {
    return (
      <div className="flex h-9 w-fit max-w-full items-center gap-2 rounded-md border bg-tint pr-1 pl-3 text-sm">
        <UserRoundIcon className="size-4 shrink-0 text-ink-2" />
        <span className="max-w-40 truncate font-medium text-ink" title={value.email}>
          {value.name}
        </span>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={`${value.name} 선택 해제`} onClick={() => onChange(null)}>
          <XIcon />
        </Button>
      </div>
    )
  }
  return (
    <div className={cn('relative', className)}>
      <Input
        id={id}
        role="combobox"
        aria-label={id ? undefined : placeholder}
        aria-autocomplete="list"
        aria-expanded={shown}
        aria-controls={shown ? listId : undefined}
        aria-activedescendant={shown && found.length ? `${listId}-${current}` : undefined}
        className="w-full"
        placeholder={placeholder}
        value={text}
        autoComplete="off"
        onChange={(event) => {
          setText(event.target.value)
          setActive(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={onKeyDown}
      />
      {shown ? (
        <ul id={listId} role="listbox" aria-label="찾은 사용자" className="absolute top-10 left-0 z-20 max-h-64 w-full min-w-64 overflow-y-auto rounded-lg bg-popover p-1.5 shadow-(--shadow-md)">
          {!candidates && results.isPending ? (
            <li className="px-2.5 py-2 text-[13px] text-ink-2">찾는 중…</li>
          ) : !candidates && results.error ? (
            <li className="px-2.5 py-2 text-[13px] text-danger-text">사용자를 찾지 못했어요. 잠시 뒤에 다시 시도하세요.</li>
          ) : found.length === 0 ? (
            <li className="px-2.5 py-2 text-[13px] text-ink-2">일치하는 사용자가 없어요.</li>
          ) : (
            found.map((person, index) => (
              <li
                key={person.id}
                id={`${listId}-${index}`}
                role="option"
                aria-selected={index === current}
                className={cn('flex cursor-pointer flex-col rounded-md px-2.5 py-1.5', index === current && 'bg-surface-2')}
                onMouseMove={() => setActive(index)}
                // The field keeps the focus, so its blur does not close the list before the choice lands.
                onMouseDown={(event) => {
                  event.preventDefault()
                  choose(person)
                }}
              >
                <span className="truncate text-sm font-medium text-ink">{person.name}</span>
                <span className="truncate text-xs text-ink-3">{person.email}</span>
              </li>
            ))
          )}
        </ul>
      ) : null}
    </div>
  )
}
