import { useEffect, useRef, useSyncExternalStore } from 'react'

/**
 * Rows picked for a bulk action on the current page (Obelisk's model, for WorkPass's lists).
 *
 * Every pickable row carries `data-pick-row="<id>"`. Lists follow Finder: ⌘/Ctrl+click adds or
 * removes one, Shift+click takes everything between the anchor (the last row clicked that way)
 * and the clicked row; a sweep or a box drag (ListGestures) picks many at once. The picks belong
 * to the page: they are dropped on navigation, with Esc, and by the bar's 선택 해제.
 */

const EMPTY: ReadonlySet<string> = new Set()
let picked: ReadonlySet<string> = EMPTY
/** Where a Shift range starts. */
let anchor: string | null = null
/** The picks a Shift range is added to: successive Shift+clicks re-draw the range instead of piling up. */
let rangeBase: ReadonlySet<string> = EMPTY

const listeners = new Set<() => void>()
/** The list element marked as being picked in (its checkboxes stay out while anything is picked). */
let marked: HTMLElement | null = null
function emit() {
  if (typeof document !== 'undefined') {
    if (picked.size) document.documentElement.dataset.picking = ''
    else delete document.documentElement.dataset.picking
    const next = picked.size && scope instanceof HTMLElement && scope.isConnected ? scope : null
    if (next !== marked) {
      if (marked) delete marked.dataset.pickingList
      if (next) next.dataset.pickingList = ''
      marked = next
    }
  }
  for (const listener of listeners) listener()
}
function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export function usePicked(): ReadonlySet<string> {
  return useSyncExternalStore(subscribe, () => picked, () => EMPTY)
}

/** One row's state, so a pick re-renders only the rows that changed. */
export function useIsPicked(id: string): boolean {
  return useSyncExternalStore(
    subscribe,
    () => picked.has(id),
    () => false,
  )
}

export function getPicked(): ReadonlySet<string> {
  return picked
}

export function setPicked(ids: Iterable<string>, options: { anchor?: string | null } = {}) {
  const next = new Set(ids)
  if (next.size === picked.size && [...next].every((id) => picked.has(id)) && options.anchor === undefined) return
  picked = next.size ? next : EMPTY
  if (options.anchor !== undefined) anchor = options.anchor
  if (!picked.size) anchor = null
  rangeBase = picked
  emit()
}

export function clearPicks() {
  if (!picked.size && !anchor) return
  scope = null
  picked = EMPTY
  anchor = null
  rangeBase = EMPTY
  emit()
}

/** Drop rows that left the list (deleted, or filtered away). */
export function unpick(ids: Iterable<string>) {
  const gone = new Set(ids)
  if (![...picked].some((id) => gone.has(id)) && !(anchor && gone.has(anchor))) return
  const next = [...picked].filter((id) => !gone.has(id))
  picked = next.length ? new Set(next) : EMPTY
  if ((anchor && gone.has(anchor)) || !picked.size) anchor = null
  rangeBase = new Set([...rangeBase].filter((id) => !gone.has(id)))
  emit()
}

/** Add or remove one row. */
export function togglePick(id: string) {
  const next = new Set(picked)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  picked = next.size ? next : EMPTY
  anchor = id
  rangeBase = picked
  emit()
}

/** Shift+click: the rows from the anchor to `id`, in on-screen `order`, on top of what was picked before the range started. */
export function pickRange(order: readonly string[], id: string) {
  const from = anchor ?? id
  let a = order.indexOf(from)
  const b = order.indexOf(id)
  if (b < 0) return
  if (a < 0) a = b
  const next = new Set(rangeBase)
  for (let i = Math.min(a, b); i <= Math.max(a, b); i++) next.add(order[i]!)
  picked = next
  anchor = order[a]!
  emit()
}

/** A sweep (press on a row and drag): `base` plus the rows from `from` to `to`. */
export function pickSpan(order: readonly string[], from: string, to: string, base: ReadonlySet<string>) {
  anchor = from
  rangeBase = base
  pickRange(order, to)
}

/** Keyboard range (Shift+↑/↓): with no anchor on screen yet, `from` (the row focus is leaving) becomes one. */
export function extendRange(order: readonly string[], from: string, id: string) {
  if (!anchor || !order.includes(anchor)) {
    anchor = from
    rangeBase = picked
  }
  pickRange(order, id)
}

/**
 * A page can hold more than one list (a table of rules and one of bindings). Picks stay inside one:
 * the list a row belongs to is its closest `[data-pick-scope]`, else its table. Picking in another
 * list lets go of the first list's picks.
 */
let scope: Element | null = null

export function scopeOf(el: Element | null): Element | null {
  return el?.closest('[data-pick-scope], table') ?? null
}

/** Called before a pick lands in the row `el`: a row of another list starts afresh. */
export function enterScope(el: Element | null) {
  const next = scopeOf(el)
  if (next === scope) return
  scope = next
  // Picks made without a row in hand (⌘A, a header checkbox) may already all be in this list.
  const inside = next ? new Set([...next.querySelectorAll<HTMLElement>('[data-pick-row]')].map((row) => row.dataset.pickRow)) : null
  if (!inside || ![...picked].every((id) => inside.has(id))) {
    picked = EMPTY
    anchor = null
    rangeBase = EMPTY
  }
  emit()
}

/** Pickable rows on screen, top to bottom (what a Shift range spans), in the current list when there is one. */
export function visibleRowIds(within: Element | null = scope?.isConnected ? scope : null): string[] {
  if (typeof document === 'undefined') return []
  const out: string[] = []
  const root: ParentNode = within ?? document
  for (const el of root.querySelectorAll<HTMLElement>(within ? '[data-pick-row]' : 'main [data-pick-row]')) {
    const id = el.dataset.pickRow
    if (id && !out.includes(id)) out.push(id)
  }
  return out
}

/**
 * ⌘A. A page registers the ids its list holds (all pages of it, when it has them); the newest
 * registration wins while it is mounted. Without one, ⌘A takes the rows on screen.
 */
let selectAllSources: (() => string[])[] = []

export function useSelectAll(source: () => string[]) {
  const ref = useRef(source)
  useEffect(() => {
    ref.current = source
  })
  useEffect(() => {
    const read = () => ref.current()
    selectAllSources = [...selectAllSources, read]
    return () => {
      selectAllSources = selectAllSources.filter((entry) => entry !== read)
    }
  }, [])
}

export function selectAllIds(): string[] {
  const source = selectAllSources[selectAllSources.length - 1]
  return source ? source() : visibleRowIds()
}
