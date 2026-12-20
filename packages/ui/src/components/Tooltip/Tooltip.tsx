'use client';

import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import s from './Tooltip.module.css';

/* tip(label, { side, kbd, meta }) → spread onto any element: <button {...tip('설정', { side: 'right' })}>
   Rendered by <TooltipLayer /> (mount it once near the root) in a fixed portal, so it is never clipped
   by overflow containers. Hover (mouse/pen) or keyboard focus shows it; touch never does. Pass a falsy
   label to disable (e.g. only when a sidebar is collapsed). */

export type TipSide = 'top' | 'right' | 'bottom' | 'left';

export interface TipProps {
  'data-tip'?: string;
  'data-tip-side'?: TipSide;
  'data-tip-kbd'?: string;
  'data-tip-meta'?: string;
}

/** Tooltip attributes for any element. Shown by the one <TooltipLayer> on the page. */
export function tip(label: string | null | undefined | false, opts: { side?: TipSide; kbd?: string; meta?: string | number | null } = {}): TipProps {
  if (!label) return {};
  const meta = opts.meta === undefined || opts.meta === null || opts.meta === '' ? undefined : String(opts.meta);
  return { 'data-tip': label, 'data-tip-side': opts.side, 'data-tip-kbd': opts.kbd, 'data-tip-meta': meta };
}

interface TipState {
  label: string;
  meta?: string;
  kbd?: string;
  side: TipSide;
  rect: DOMRect;
}

/**
 * Shows the tooltip of whatever `[data-tip]` element is hovered or keyboard-focused: after 180ms,
 * at once when moving between tips. Hidden while `<html data-dragging>` is set.
 */
export function TooltipLayer() {
  const [state, setState] = useState<TipState | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let current: HTMLElement | null = null;
    let timer: number | undefined;
    let lastHide = 0;

    const read = (el: HTMLElement): TipState | null => {
      const label = el.dataset.tip;
      if (!label) return null;
      return {
        label,
        meta: el.dataset.tipMeta || undefined,
        kbd: el.dataset.tipKbd || undefined,
        side: (el.dataset.tipSide as TipSide | undefined) || 'right',
        rect: el.getBoundingClientRect(),
      };
    };
    const show = (el: HTMLElement, instant: boolean) => {
      current = el;
      window.clearTimeout(timer);
      const run = () => {
        if (current === el) setState(read(el));
      };
      if (instant || Date.now() - lastHide < 400) run();
      else timer = window.setTimeout(run, 180);
    };
    const hide = () => {
      window.clearTimeout(timer);
      if (current) lastHide = Date.now();
      current = null;
      setState(null);
    };
    const target = (t: EventTarget | null) => (t instanceof Element ? t.closest<HTMLElement>('[data-tip]') : null);

    const onMove = (e: PointerEvent) => {
      if (e.pointerType === 'touch') return;
      // No tooltips while something is being dragged around.
      if (document.documentElement.dataset.dragging !== undefined) {
        if (current) hide();
        return;
      }
      const el = target(e.target);
      if (el?.dataset.tip) {
        if (el !== current) show(el, false);
      } else if (current) hide();
    };
    const onOut = (e: PointerEvent) => {
      if (!e.relatedTarget) hide();
    };
    const onFocusIn = (e: FocusEvent) => {
      const el = target(e.target);
      if (!el?.dataset.tip) return;
      let visible = false;
      try {
        visible = el.matches(':focus-visible');
      } catch {}
      if (visible) show(el, true);
    };

    document.addEventListener('pointermove', onMove, { passive: true });
    document.addEventListener('pointerout', onOut);
    document.addEventListener('focusin', onFocusIn);
    document.addEventListener('focusout', hide);
    document.addEventListener('pointerdown', hide, true);
    document.addEventListener('keydown', hide, true);
    window.addEventListener('scroll', hide, true);
    window.addEventListener('blur', hide);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerout', onOut);
      document.removeEventListener('focusin', onFocusIn);
      document.removeEventListener('focusout', hide);
      document.removeEventListener('pointerdown', hide, true);
      document.removeEventListener('keydown', hide, true);
      window.removeEventListener('scroll', hide, true);
      window.removeEventListener('blur', hide);
    };
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!state || !el) {
      setPos(null);
      return;
    }
    const { rect, side } = state;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    const gap = 8;
    let top: number;
    let left: number;
    if (side === 'right') {
      left = rect.right + gap;
      top = rect.top + rect.height / 2 - h / 2;
    } else if (side === 'left') {
      left = rect.left - gap - w;
      top = rect.top + rect.height / 2 - h / 2;
    } else if (side === 'bottom') {
      top = rect.bottom + gap - 2;
      left = rect.left + rect.width / 2 - w / 2;
    } else {
      top = rect.top - gap - h + 2;
      left = rect.left + rect.width / 2 - w / 2;
    }
    left = Math.max(8, Math.min(left, window.innerWidth - w - 8));
    top = Math.max(8, Math.min(top, window.innerHeight - h - 8));
    setPos({ top, left });
  }, [state]);

  if (!state || typeof document === 'undefined') return null;
  return createPortal(
    <div
      ref={ref}
      className={s.tipLayer}
      role="tooltip"
      style={{ transform: `translate(${pos?.left ?? -9999}px, ${pos?.top ?? -9999}px)`, visibility: pos ? 'visible' : 'hidden' }}
    >
      <span>{state.label}</span>
      {state.meta && <span className={s.tipMeta}>{state.meta}</span>}
      {state.kbd && <kbd>{state.kbd}</kbd>}
    </div>,
    document.body,
  );
}
