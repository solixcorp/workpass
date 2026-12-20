'use client';

import { useEffect, useLayoutEffect, useRef, useState, type ComponentProps, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { cx } from '../../lib/cx';
import { markDismissPress } from '../../lib/dismiss';
import s from './Popover.module.css';

export interface PopoverProps {
  /** The element it hangs from (its trigger). Presses on the anchor do not close it. */
  anchor: RefObject<HTMLElement | null>;
  open: boolean;
  onClose: () => void;
  children: ReactNode;
  /** Line up with the anchor's left (start) or right (end) edge. */
  align?: 'start' | 'end';
  width?: number;
  className?: string;
  /** The panel's id, for the opener's `aria-controls`. */
  id?: string;
  /** The panel's accessible name (it is a `dialog`). */
  'aria-label'?: string;
  /** Focused as soon as the panel is placed and shown (a search field inside it). */
  initialFocus?: RefObject<HTMLElement | null>;
}

/**
 * Anchored floating panel in a portal. Opens below its anchor, flips above when there is no room,
 * stays 8px inside the viewport, and closes on an outside press or Escape.
 */
export function Popover({ anchor, open, onClose, children, align = 'start', width, className, id, 'aria-label': ariaLabel, initialFocus }: PopoverProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);

  useLayoutEffect(() => {
    if (!open) {
      setPos(null);
      return;
    }
    const place = () => {
      const a = anchor.current?.getBoundingClientRect();
      const el = ref.current;
      if (!a || !el) return;
      const w = el.offsetWidth;
      const h = el.offsetHeight;
      let left = align === 'end' ? a.right - w : a.left;
      left = Math.max(8, Math.min(left, window.innerWidth - w - 8));
      let top = a.bottom + 6;
      if (top + h > window.innerHeight - 8 && a.top - h - 6 > 8) top = a.top - h - 6;
      top = Math.max(8, Math.min(top, window.innerHeight - h - 8));
      setPos({ top, left });
    };
    place();
    // Content can change size while open (e.g. a menu that turns into a date picker).
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(place) : null;
    if (ref.current) ro?.observe(ref.current);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      ro?.disconnect();
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [open, anchor, align]);

  // Hidden until it is placed, and a hidden element can't take focus: wait for the first placement.
  const placed = pos !== null;
  useEffect(() => {
    if (open && placed) initialFocus?.current?.focus({ preventScroll: true });
  }, [open, placed, initialFocus]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (ref.current?.contains(t) || anchor.current?.contains(t)) return;
      // The press only closes the popover: a list under it must not also act on it.
      markDismissPress(e);
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey, true);
    };
  }, [open, onClose, anchor]);

  if (!open || typeof document === 'undefined') return null;
  return createPortal(
    <div
      ref={ref}
      className={cx(s.popover, className)}
      style={{ top: pos?.top ?? -9999, left: pos?.left ?? -9999, width, visibility: pos ? 'visible' : 'hidden' }}
      role="dialog"
      id={id}
      aria-label={ariaLabel}
    >
      {children}
    </div>,
    document.body,
  );
}

/**
 * The popover's panel on its own (fixed, hairline ring, shadow, 6px padding), for menus that place
 * themselves, such as a context menu at the pointer.
 */
export function PopoverSurface({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.popover, className)} {...rest} />;
}
