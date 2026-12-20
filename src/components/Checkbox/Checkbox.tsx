'use client';

import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { tip } from '../Tooltip/Tooltip';
import s from './Checkbox.module.css';

export type CheckboxStatus = 'todo' | 'doing' | 'done' | 'canceled';
/** 0 없음 · 1 낮음 · 2 보통 · 3 높음 */
export type CheckboxPriority = 0 | 1 | 2 | 3;

export type CheckboxProps = Omit<ComponentProps<'button'>, 'onToggle' | 'children'> & {
  /** `doing` shows a half-filled disc, `done` a filled one with a tick. */
  status?: CheckboxStatus;
  /** Tints the ring: 높음 red · 보통 amber · 낮음 blue. */
  priority?: CheckboxPriority;
  /** Called on click (the click does not reach the row behind it). */
  onToggle?: () => void;
  /** Outer size in px (18 in rows, 22 in the task panel). */
  size?: number;
  /** Play the completion once: the tick draws in. Set while a row is completing. */
  animate?: boolean;
  /** Read-only task: shown, but can't be ticked (dashed ring, "보기 전용" tooltip). */
  disabled?: boolean;
};

/**
 * Round task checkbox. Priority tints the ring (높음 red · 보통 amber · 낮음 blue), "doing" shows a
 * half-filled disc, done is filled with the primary colour. `animate` plays the completion once.
 */
export function Checkbox({
  status = 'todo',
  priority = 0,
  onToggle,
  size = 18,
  animate = false,
  disabled = false,
  className,
  style,
  onClick,
  ...rest
}: CheckboxProps) {
  const done = status === 'done';
  return (
    <button
      type="button"
      className={cx(s.check, className)}
      data-priority={priority}
      data-done={done}
      data-doing={status === 'doing'}
      data-animate={animate}
      // --fill: the inset that exactly covers the disc, so the fill uses its whole transition
      style={{ width: size, height: size, ['--fill' as string]: `${size / 2}px`, ...style }}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onClick?.(e);
        onToggle?.();
      }}
      aria-label={disabled ? '보기 전용' : done ? '완료 취소' : '완료'}
      {...tip(disabled && '보기 전용: 쓰기 권한이 없어요', { side: 'top' })}
      {...rest}
    >
      <svg viewBox="0 0 24 24" width={size - 6} height={size - 6} aria-hidden="true">
        <path d="m5 12.5 4.5 4.5L19 7.5" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </button>
  );
}
