'use client';

import { useEffect, useLayoutEffect, useRef, type ComponentProps, type KeyboardEvent } from 'react';
import { cx } from '../../lib/cx';
import s from './Input.module.css';

type Invalid = {
  /** Red border and ring (sets aria-invalid). */
  invalid?: boolean;
};

/** Class string for the boxed field look. */
export function inputClass(className?: string): string {
  return cx(s.input, className);
}

/** 36px text field. */
export function Input({ className, invalid, ...rest }: ComponentProps<'input'> & Invalid) {
  return <input className={cx(s.input, className)} aria-invalid={invalid || rest['aria-invalid'] || undefined} {...rest} />;
}

/** Native select in the field look, with its own chevron. */
export function Select({ className, invalid, ...rest }: ComponentProps<'select'> & Invalid) {
  return <select className={cx(s.input, className)} aria-invalid={invalid || rest['aria-invalid'] || undefined} {...rest} />;
}

/**
 * Multi-line field. Boxed by default (min 80px, resizable); `bare` drops the box for inline editors.
 */
export function Textarea({ className, invalid, bare, ...rest }: ComponentProps<'textarea'> & Invalid & { bare?: boolean }) {
  return (
    <textarea
      className={cx(s.input, bare && s.textarea, className)}
      aria-invalid={invalid || rest['aria-invalid'] || undefined}
      {...rest}
    />
  );
}

export interface AutoTextareaProps {
  value: string;
  onChange: (v: string) => void;
  onBlur?: () => void;
  onKeyDown?: (e: KeyboardEvent<HTMLTextAreaElement>) => void;
  placeholder?: string;
  className?: string;
  minRows?: number;
  autoFocus?: boolean;
  'aria-label'?: string;
}

/** Borderless textarea that grows with its content (task titles, notes). */
export function AutoTextarea({ value, onChange, onBlur, onKeyDown, placeholder, className, minRows = 1, autoFocus, ...aria }: AutoTextareaProps) {
  const ref = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.height = '0px';
    el.style.height = `${el.scrollHeight}px`;
  }, [value]);
  // Re-fit when the width changes (e.g. a panel animating in from 0px wide would otherwise leave
  // the text measured at one character per line).
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    let width = el.clientWidth;
    let raf = 0;
    const ro = new ResizeObserver(() => {
      if (el.clientWidth === width) return;
      width = el.clientWidth;
      // next frame, so resizing inside the observer callback can't trip the
      // "ResizeObserver loop completed with undelivered notifications" error
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        el.style.height = '0px';
        el.style.height = `${el.scrollHeight}px`;
      });
    });
    ro.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, []);
  return (
    <textarea
      ref={ref}
      rows={minRows}
      value={value}
      placeholder={placeholder}
      className={cx(s.textarea, className)}
      onChange={(e) => onChange(e.target.value)}
      onBlur={onBlur}
      onKeyDown={onKeyDown}
      autoFocus={autoFocus}
      {...aria}
    />
  );
}
