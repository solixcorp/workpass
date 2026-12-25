import { useCallback, type Ref } from 'react'

/** Phones, where a dialog is a sheet at the bottom (DIALOG_SURFACE's max-sm). */
const SHEET_MEDIA = '(max-width: 639.98px)'

/** A drag let go this far down (a third of the sheet, 160px at most), or flicked down, closes the sheet. */
export function dragCloses(distance: number, velocity: number, height: number): boolean {
  if (distance <= 0) return false
  if (velocity > 0.5 && distance > 24) return true
  return distance > Math.min(160, height / 3)
}

/** A touch on a field is the field's: typing, picking a code digit, selecting text. */
const FIELD = 'input, textarea, select, [contenteditable=""], [contenteditable="true"], [data-input-otp], [role="slider"]'

function scrolledInside(target: Element, sheet: HTMLElement): boolean {
  for (let node: Element | null = target; node && node !== sheet; node = node.parentElement) {
    if (node instanceof HTMLElement && node.scrollTop > 0 && node.scrollHeight > node.clientHeight) return true
  }
  return sheet.scrollTop > 0
}

function overlayOf(sheet: HTMLElement): HTMLElement | null {
  const overlays = document.querySelectorAll<HTMLElement>('[data-slot$="-overlay"][data-state="open"]')
  const overlay = overlays[overlays.length - 1]
  return overlay && overlay.compareDocumentPosition(sheet) & Node.DOCUMENT_POSITION_FOLLOWING ? overlay : null
}

/**
 * Dragging a bottom sheet down closes it, as on a phone's own sheets. It starts on the grab handle or the sticky
 * header, or anywhere once the sheet is scrolled to its top, never on a field. The sheet follows the finger and the
 * backdrop fades with it. Let go far enough (or flicked) it closes by a synthetic Escape, so it goes the same way as
 * Esc and 취소: a dialog that stays open while something is pending, or cannot be dismissed, keeps itself open and
 * the sheet springs back.
 *
 * Returns a ref for the sheet's element, passing it on to `forwarded` as well. It stays the same between renders,
 * so a render in the middle of a drag does not drop it.
 */
export function useSheetDrag<T extends HTMLElement>(forwarded?: Ref<T>, enabled = true) {
  return useCallback(
    (sheet: T | null) => {
      const forwardedCleanup = setRef(forwarded, sheet)
      const detach = sheet && enabled ? attach(sheet) : undefined
      return () => {
        detach?.()
        if (forwardedCleanup) forwardedCleanup()
        else setRef(forwarded, null)
      }
    },
    [forwarded, enabled],
  )
}

function setRef<T>(ref: Ref<T> | undefined, value: T | null): (() => void) | undefined {
  if (typeof ref === 'function') {
    const cleanup = ref(value)
    return typeof cleanup === 'function' ? cleanup : undefined
  }
  if (ref) ref.current = value
  return undefined
}

function attach(sheet: HTMLElement): () => void {
  let startX = 0
  let startY = 0
  let tracking = false
  let dragging = false
  let distance = 0
  let samples: Array<{ y: number; t: number }> = []
  let overlay: HTMLElement | null = null
  let settle: ReturnType<typeof setTimeout> | undefined

  const reduced = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches
  const place = (y: number, animate: boolean) => {
    const transition = animate && !reduced() ? 'transform var(--dur) var(--ease-out), opacity var(--dur) var(--ease-out)' : 'none'
    sheet.style.transition = transition
    sheet.style.transform = y ? `translateY(${y}px)` : ''
    if (overlay) {
      overlay.style.transition = transition
      overlay.style.opacity = y ? String(Math.max(0, 1 - y / Math.max(sheet.offsetHeight, 1))) : ''
    }
  }
  const springBack = () => {
    delete sheet.dataset.sheetDismissed
    place(0, true)
    clearTimeout(settle)
    settle = setTimeout(() => {
      sheet.style.transition = ''
      if (overlay) overlay.style.transition = ''
    }, 400)
  }

  const onStart = (event: TouchEvent) => {
    tracking = false
    if (event.touches.length !== 1 || !window.matchMedia(SHEET_MEDIA).matches || sheet.dataset.state !== 'open') return
    const target = event.target instanceof Element ? event.target : null
    if (!target || target.closest(FIELD)) return
    const selection = window.getSelection()
    if (selection && !selection.isCollapsed && sheet.contains(selection.anchorNode)) return
    const onTop = target.closest('[data-sheet-handle], [data-slot$="-header"]')
    if (!onTop && scrolledInside(target, sheet)) return
    const touch = event.touches[0]!
    startX = touch.clientX
    startY = touch.clientY
    tracking = true
    dragging = false
    distance = 0
    samples = [{ y: touch.clientY, t: event.timeStamp }]
  }

  const onMove = (event: TouchEvent) => {
    if (!tracking) return
    const touch = event.touches[0]
    if (!touch) return
    const dy = touch.clientY - startY
    const dx = touch.clientX - startX
    if (!dragging) {
      if (Math.abs(dy) < 6 && Math.abs(dx) < 6) return
      // Up or sideways is the sheet's own scrolling (or nothing): leave it alone.
      if (dy <= 0 || Math.abs(dx) > Math.abs(dy)) {
        tracking = false
        return
      }
      dragging = true
      overlay = overlayOf(sheet)
      clearTimeout(settle)
    }
    event.preventDefault()
    distance = Math.max(0, dy)
    samples.push({ y: touch.clientY, t: event.timeStamp })
    if (samples.length > 6) samples.shift()
    place(distance, false)
  }

  const onEnd = (event: TouchEvent) => {
    if (!tracking) return
    tracking = false
    if (!dragging) return
    dragging = false
    const first = samples[0]!
    const last = samples[samples.length - 1]!
    const velocity = last.t > first.t ? (last.y - first.y) / (last.t - first.t) : 0
    if (event.type === 'touchcancel' || !dragCloses(distance, velocity, sheet.offsetHeight)) {
      springBack()
      return
    }
    sheet.style.setProperty('--sheet-drag', `${distance}px`)
    sheet.dataset.sheetDismissed = ''
    sheet.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true }))
    // The dialog decides; if it is still open two frames on, it said no.
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        if (sheet.isConnected && sheet.dataset.state === 'open') springBack()
      }),
    )
  }

  sheet.addEventListener('touchstart', onStart, { passive: true })
  sheet.addEventListener('touchmove', onMove, { passive: false })
  sheet.addEventListener('touchend', onEnd)
  sheet.addEventListener('touchcancel', onEnd)
  return () => {
    clearTimeout(settle)
    sheet.removeEventListener('touchstart', onStart)
    sheet.removeEventListener('touchmove', onMove)
    sheet.removeEventListener('touchend', onEnd)
    sheet.removeEventListener('touchcancel', onEnd)
  }
}
