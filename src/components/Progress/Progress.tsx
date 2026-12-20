import type { CSSProperties } from 'react';
import { cx } from '../../lib/cx';
import s from './Progress.module.css';

export interface ProgressProps {
  value: number;
  max?: number;
  /** Bar colour; ink when left out. */
  tone?: 'ok' | 'warn' | 'danger' | 'info';
  /** 3 / 4 (default) / 6 px track. */
  size?: 'sm' | 'md' | 'lg';
  /** What it measures, for screen readers. Without it (or `aria-labelledby`) the bar is decorative. */
  label?: string;
  'aria-labelledby'?: string;
  className?: string;
  style?: CSSProperties;
}

/** Thin progress track (role="progressbar"). */
export function Progress({ value, max = 100, tone, size = 'md', label, 'aria-labelledby': labelledBy, className, style }: ProgressProps) {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  // A progressbar needs a name; one without is decoration next to a figure that already says it.
  const named = !!(label || labelledBy);
  return (
    <div
      className={cx(s.progress, className)}
      data-tone={tone}
      data-size={size === 'md' ? undefined : size}
      role={named ? 'progressbar' : undefined}
      aria-valuemin={named ? 0 : undefined}
      aria-valuemax={named ? max : undefined}
      aria-valuenow={named ? value : undefined}
      aria-label={label}
      aria-labelledby={labelledBy}
      aria-hidden={named ? undefined : true}
      style={style}
    >
      <span className={s.progressBar} style={{ width: `${pct}%` }} />
    </div>
  );
}
