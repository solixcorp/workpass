'use client';

import { useLayoutEffect, useRef, type ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Segmented.module.css';

export type SegmentedControlProps = ComponentProps<'div'> & {
  /** 30px instead of 36px. */
  size?: 'sm' | 'md';
  /** Stretch to the full width, segments sharing it equally. */
  full?: boolean;
};

/** What marks a segment as chosen, whichever role the control has. */
const CHOSEN = ":scope > [aria-pressed='true'], :scope > [aria-selected='true'], :scope > [aria-checked='true'], :scope > [data-active='true']";

/**
 * Muted pill holding a few <Segment>s. Give it the role that fits: `group` (toggle buttons with
 * aria-pressed), `tablist` (tabs with aria-selected) or `radiogroup`.
 *
 * The chosen segment's white pill is one thumb that slides to the new choice. It follows whatever
 * marks a segment as chosen (aria-pressed / aria-selected / aria-checked / data-active), so callers
 * only set that state. Before the first measure (server render) each chosen segment paints its own pill.
 */
export function SegmentedControl({ size, full, className, ref, ...rest }: SegmentedControlProps) {
  const own = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const root = own.current;
    if (!root) return;
    let frame = 0;
    let shown: HTMLElement | null = null;

    /** Put the thumb under the chosen segment. `slide` false jumps there (first paint, resizes). */
    const place = (slide: boolean) => {
      const chosen = root.querySelector<HTMLElement>(CHOSEN);
      cancelAnimationFrame(frame);
      if (!chosen) {
        root.dataset.thumb = 'empty';
        shown = null;
        return;
      }
      // Coming back from "nothing chosen" fades in where it lands instead of sliding from a stale spot.
      const jump = !slide || !shown;
      if (jump) root.dataset.thumb = 'still';
      root.style.setProperty('--thumb-x', `${chosen.offsetLeft}px`);
      root.style.setProperty('--thumb-w', `${chosen.offsetWidth}px`);
      shown = chosen;
      if (jump) {
        // let the jump paint without a transition, then arm the slide for the next change
        frame = requestAnimationFrame(() => {
          frame = requestAnimationFrame(() => {
            if (root.dataset.thumb === 'still') root.dataset.thumb = 'on';
          });
        });
      } else {
        root.dataset.thumb = 'on';
      }
    };

    place(false);

    // Width changes (a label's count, a full-width control on a narrower page) move it without a slide.
    const sizes = new ResizeObserver(() => place(false));
    const watchSizes = () => {
      sizes.observe(root);
      for (const child of root.children) sizes.observe(child);
    };
    watchSizes();

    const choices = new MutationObserver(() => {
      watchSizes(); // segments added since
      place(true);
    });
    choices.observe(root, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ['aria-pressed', 'aria-selected', 'aria-checked', 'data-active'],
    });

    return () => {
      cancelAnimationFrame(frame);
      choices.disconnect();
      sizes.disconnect();
      delete root.dataset.thumb;
    };
  }, []);

  return (
    <div
      ref={(node) => {
        own.current = node;
        if (typeof ref === 'function') return ref(node);
        if (ref) ref.current = node;
      }}
      className={cx(s.segmented, className)}
      data-size={size === 'sm' ? 'sm' : undefined}
      data-full={full ? 'true' : undefined}
      {...rest}
    />
  );
}

export type SegmentProps = ComponentProps<'button'> & {
  /**
   * The chosen segment. Sets data-active; set the matching ARIA state yourself
   * (aria-pressed, aria-selected or aria-checked), which also draws it as chosen.
   */
  active?: boolean;
};

/** One choice in a SegmentedControl. */
export function Segment({ active, className, type, ...rest }: SegmentProps) {
  return <button type={type ?? 'button'} className={cx(s.segment, className)} data-active={active ? 'true' : undefined} {...rest} />;
}
