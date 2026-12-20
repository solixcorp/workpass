import { useEffect, useRef } from 'react'
import { clearPicks, enterScope, getPicked, pickSpan, scopeOf, setPicked, visibleRowIds } from '@/lib/selection'

/**
 * Mouse gestures over the pickable rows (`[data-pick-row]`) inside `main` — Obelisk's list
 * gestures, for WorkPass's tables and card lists. Pen too; never touch, where a drag is a scroll.
 *
 * - sweep: press on a row and drag, the rows between become picked
 * - box: press on empty space (gutters, beside the table, under the list) and drag, every row the
 *   box touches becomes picked; a plain click there lets go of the picks
 *
 * ⌘/Ctrl or Shift at the press adds to the picks instead of replacing them; Esc mid-gesture puts
 * them back. Text stays copyable: a press on code, on `[data-selectable]` or with ⌥/Alt held is
 * left to the browser, and a double-click still selects a word.
 */

/** Movement before a press becomes a gesture (below it, it is a click). */
const SLOP = 5
/** Auto-scroll zone at the top and bottom of the window, and the fastest step per frame. */
const EDGE = 48
const MAX_SCROLL = 16
/** A press here is a click on something (or a text selection), never the start of a gesture. */
const NO_GESTURE = [
  'button',
  'a',
  'input',
  'textarea',
  'select',
  'label',
  'summary',
  'code',
  'pre',
  'kbd',
  '[contenteditable="true"]',
  '[role="button"]',
  '[role="checkbox"]',
  '[role="switch"]',
  '[role="tab"]',
  '[role="combobox"]',
  '[role="toolbar"]',
  '[role="menu"]',
  '[role="dialog"]',
  '[role="alertdialog"]',
  '[role="slider"]',
  '[data-selectable]',
  '[data-gesture="off"]',
  '[data-slot="sidebar"]',
].join(', ')

type Mode = 'sweep' | 'box'

interface Session {
  pointerId: number
  mode: Mode
  active: boolean
  /** Esc went in mid-gesture: the release only has to swallow its click. */
  cancelled: boolean
  /** A menu or popover was open at the press: the press only closes it. */
  dismissing: boolean
  start: { x: number; y: number }
  /** `scrollY` at the press, so the box's corner stays on the content while the page scrolls. */
  startScroll: number
  last: { x: number; y: number }
  /** Picks when the press happened (Esc puts them back). */
  before: ReadonlySet<string>
  /** What a sweep or a box adds to: the picks with ⌘/Shift held, else nothing. */
  base: ReadonlySet<string>
  from: string | null
  over: string | null
  /** The list being picked from (a sweep's row's list; the first list a box reaches). */
  scope: Element | null
  dirty: boolean
  lastScroll: number
  /** No list on this page: a plain click still lets go of the picks, a drag stays a text selection. */
  clickOnly: boolean
}

const EMPTY: ReadonlySet<string> = new Set()

function speed(distToEdge: number): number {
  const t = Math.min(1, Math.max(0, (EDGE - distToEdge) / EDGE))
  return Math.round(MAX_SCROLL * t * t)
}

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>) {
  return a.size === b.size && [...a].every((id) => b.has(id))
}

/** The click the browser fires right after a gesture's release must not follow a link or toggle a row. */
function swallowNextClick() {
  const swallow = (event: Event) => {
    event.stopPropagation()
    event.preventDefault()
    off()
  }
  const off = () => {
    window.removeEventListener('click', swallow, true)
    window.removeEventListener('pointerdown', off, true)
  }
  window.addEventListener('click', swallow, true)
  window.addEventListener('pointerdown', off, true)
  window.setTimeout(off, 0)
}

function rowEls(main: ParentNode): HTMLElement[] {
  return Array.from(main.querySelectorAll<HTMLElement>('[data-pick-row]'))
}

/** The row whose band is nearest to `y` (the pointer may be between rows, above the list or below it). */
function rowNearest(els: HTMLElement[], y: number): HTMLElement | null {
  let best: HTMLElement | null = null
  let bestDist = Infinity
  for (const el of els) {
    const rect = el.getBoundingClientRect()
    const d = y < rect.top ? rect.top - y : y > rect.bottom ? y - rect.bottom : 0
    if (d < bestDist) {
      best = el
      bestDist = d
      if (d === 0) break
    }
  }
  return best
}

export function ListGestures() {
  const boxRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const main = document.querySelector<HTMLElement>('main')
    if (!main) return
    let session: Session | null = null
    let raf = 0

    // The sticky top bar covers the first stretch of the page.
    const topEdge = () => main.querySelector<HTMLElement>(':scope > header')?.getBoundingClientRect().bottom ?? 0

    const autoScroll = (ss: Session) => {
      const top = topEdge()
      const bottom = window.innerHeight
      const y = ss.last.y
      const dy = y < top + EDGE ? -speed(y - top) : y > bottom - EDGE ? speed(bottom - y) : 0
      if (dy) window.scrollBy(0, dy)
    }

    const drawBox = (ss: Session) => {
      const box = boxRef.current
      if (!box) return
      const y0 = ss.start.y - (window.scrollY - ss.startScroll)
      const m = main.getBoundingClientRect()
      const top = Math.max(Math.min(y0, ss.last.y), topEdge())
      const bottom = Math.min(Math.max(y0, ss.last.y), window.innerHeight)
      const left = Math.max(Math.min(ss.start.x, ss.last.x), m.left)
      const right = Math.min(Math.max(ss.start.x, ss.last.x), m.right)
      box.hidden = bottom <= top || right <= left
      box.style.transform = `translate(${left}px, ${top}px)`
      box.style.width = `${Math.max(0, right - left)}px`
      box.style.height = `${Math.max(0, bottom - top)}px`
      // Rows are hit against the whole box, also the part scrolled out of view.
      const hitTop = Math.min(y0, ss.last.y)
      const hitBottom = Math.max(y0, ss.last.y)
      const hitLeft = Math.min(ss.start.x, ss.last.x)
      const hitRight = Math.max(ss.start.x, ss.last.x)
      const next = new Set(ss.base)
      for (const el of rowEls(ss.scope ?? main)) {
        const rect = el.getBoundingClientRect()
        if (rect.bottom < hitTop || rect.top > hitBottom || rect.right < hitLeft || rect.left > hitRight) continue
        // The box picks in one list: the first one it reaches.
        if (!ss.scope) {
          ss.scope = scopeOf(el)
          enterScope(el)
        }
        if (scopeOf(el) !== ss.scope) continue
        next.add(el.dataset.pickRow!)
      }
      if (!sameSet(next, getPicked())) setPicked(next)
    }

    const sweep = (ss: Session) => {
      const list = ss.scope ?? main
      const id = rowNearest(rowEls(list), ss.last.y)?.dataset.pickRow
      if (!id || id === ss.over || !ss.from) return
      ss.over = id
      pickSpan(visibleRowIds(ss.scope), ss.from, id, ss.base)
    }

    const frame = () => {
      raf = 0
      const ss = session
      if (!ss?.active || ss.cancelled) return
      autoScroll(ss)
      if (window.scrollY !== ss.lastScroll) {
        ss.lastScroll = window.scrollY
        ss.dirty = true
      }
      if (ss.dirty) {
        ss.dirty = false
        if (ss.mode === 'sweep') sweep(ss)
        else drawBox(ss)
      }
      raf = requestAnimationFrame(frame)
    }

    const hideVisuals = () => {
      cancelAnimationFrame(raf)
      raf = 0
      if (boxRef.current) boxRef.current.hidden = true
    }

    const activate = (ss: Session) => {
      if (ss.mode === 'sweep' && ss.from) {
        const row = main.querySelector(`[data-pick-row="${CSS.escape(ss.from)}"]`)
        if (scopeOf(row) !== scopeOf(document.querySelector('[data-picked="true"]'))) {
          enterScope(row)
          ss.base = new Set()
          ss.before = getPicked()
        } else enterScope(row)
      }
      ss.active = true
      ss.dirty = true
      document.documentElement.dataset.selecting = ''
      window.getSelection()?.removeAllRanges()
      try {
        main.setPointerCapture(ss.pointerId)
      } catch {
        // The pointer may already be gone.
      }
      raf = requestAnimationFrame(frame)
    }

    const end = () => {
      const ss = session
      if (!ss) return
      hideVisuals()
      // Kept until the button is up, also after Esc, so the rest of the drag does not select text.
      delete document.documentElement.dataset.selecting
      try {
        if (main.hasPointerCapture(ss.pointerId)) main.releasePointerCapture(ss.pointerId)
      } catch {
        // Released already.
      }
      session = null
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
      window.removeEventListener('pointercancel', onCancel)
      window.removeEventListener('keydown', onKey, true)
      window.removeEventListener('blur', onCancel)
      document.removeEventListener('selectstart', onSelectStart, true)
    }

    const onSelectStart = (event: Event) => {
      if (session?.active) event.preventDefault()
    }

    const onMove = (event: PointerEvent) => {
      const ss = session
      if (!ss || event.pointerId !== ss.pointerId) return
      if (ss.cancelled) {
        window.getSelection()?.removeAllRanges()
        return
      }
      ss.last = { x: event.clientX, y: event.clientY }
      ss.dirty = true
      if (!ss.active) {
        if (Math.hypot(event.clientX - ss.start.x, event.clientY - ss.start.y) < SLOP) return
        // A drag that starts on text keeps selecting text when the page has no list to pick from.
        if (ss.clickOnly) return void end()
        activate(ss)
      }
      window.getSelection()?.removeAllRanges()
    }

    const onUp = (event: PointerEvent) => {
      const ss = session
      if (!ss || event.pointerId !== ss.pointerId) return
      if (!ss.active) {
        // A plain click on empty space lets go of the picks (unless it only closed a menu); on a row the row decides.
        if (ss.mode === 'box' && !ss.cancelled && !ss.dismissing) clearPicks()
        end()
        return
      }
      swallowNextClick()
      end()
    }

    /** The pointer was taken away (the window lost focus, the OS cancelled it): the picks so far stay. */
    const onCancel = (event: Event) => {
      if (event instanceof PointerEvent && session && event.pointerId !== session.pointerId) return
      end()
    }

    const onKey = (event: KeyboardEvent) => {
      const ss = session
      if (event.key !== 'Escape' || !ss?.active || ss.cancelled) return
      event.preventDefault()
      event.stopPropagation() // the page's Esc would also drop the picks
      ss.cancelled = true
      hideVisuals()
      setPicked(ss.before)
    }

    const onDown = (event: PointerEvent) => {
      if (event.button !== 0 || !event.isPrimary || event.pointerType === 'touch' || event.altKey) return
      if (session) end()
      const target = event.target instanceof Element ? event.target : null
      if (!target) return
      // A row whose body is one big button (a notification) marks it data-pick-main: a drag may start there.
      const control = target.closest(NO_GESTURE)
      if (control && !control.matches('[data-pick-main]')) return
      // A press on the page's scrollbar.
      if (event.clientX >= document.documentElement.clientWidth) return
      // Something modal is open (a dialog or a sheet over the page): the press belongs to it.
      if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]')) return
      const row = target.closest<HTMLElement>('[data-pick-row]')
      const additive = event.metaKey || event.ctrlKey || event.shiftKey
      const picks = getPicked()
      const mode: Mode = row ? 'sweep' : 'box'
      const at = { x: event.clientX, y: event.clientY }
      session = {
        pointerId: event.pointerId,
        mode,
        active: false,
        cancelled: false,
        dismissing: Boolean(document.querySelector('[role="menu"], [role="listbox"]')),
        start: at,
        startScroll: window.scrollY,
        last: at,
        before: picks,
        base: additive ? picks : EMPTY,
        from: row?.dataset.pickRow ?? null,
        over: null,
        scope: row ? scopeOf(row) : null,
        dirty: false,
        lastScroll: window.scrollY,
        clickOnly: mode === 'box' && !rowEls(main).length,
      }
      window.addEventListener('pointermove', onMove)
      window.addEventListener('pointerup', onUp)
      window.addEventListener('pointercancel', onCancel)
      window.addEventListener('keydown', onKey, true)
      window.addEventListener('blur', onCancel)
      document.addEventListener('selectstart', onSelectStart, true)
    }

    main.addEventListener('pointerdown', onDown)
    return () => {
      main.removeEventListener('pointerdown', onDown)
      end()
    }
  }, [])

  return (
    <div
      ref={boxRef}
      hidden
      aria-hidden="true"
      // Obelisk's box: a hairline in the ink at 45%, a 6% wash, never in the way of the pointer.
      className="pointer-events-none fixed top-0 left-0 z-40 rounded-xs border border-[color-mix(in_srgb,var(--text)_45%,transparent)] bg-[color-mix(in_srgb,var(--text)_6%,transparent)]"
    />
  )
}
