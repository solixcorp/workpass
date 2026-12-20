import type { ComponentProps, CSSProperties, ReactNode } from 'react';
import { tip } from '../../components/Tooltip/Tooltip';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './Signals.module.css';

/* Small read-outs that sit next to a task: on-time odds, priority, Jev's mark and confidence. */

/* ───────── on-time odds */

/** Tone for a chance of finishing on time: 80% and up `ok`, 50% and up `warn`, below that `danger`, unknown `muted`. */
export function oddsTone(p: number | null | undefined): 'ok' | 'warn' | 'danger' | 'muted' {
  if (p == null) return 'muted';
  if (p >= 0.8) return 'ok';
  if (p >= 0.5) return 'warn';
  return 'danger';
}

export type OddsBadgeProps = Omit<ComponentProps<'span'>, 'children'> & {
  /**
   * The forecast for one task. `onTime` is the chance (0–1) it is done by its due date, `null` without one;
   * `p85` is the day it is 85% sure to be done by, already formatted, or `null` past the forecast horizon.
   * Nothing renders without a chance.
   */
  odds: { onTime: number | null; p85: string | null } | null | undefined;
  /** Just "72%" instead of "제때 끝낼 확률 72%" (dense rows). */
  compact?: boolean;
};

/** "제때 끝낼 확률 72%" next to a due date, toned by the chance, with what it rests on in the tooltip. */
export function OddsBadge({ odds, compact = false, className, ...rest }: OddsBadgeProps) {
  if (!odds || odds.onTime == null) return null;
  const pct = `${Math.round(odds.onTime * 100)}%`;
  const label = compact ? pct : `제때 끝낼 확률 ${pct}`;
  const detail = odds.p85 ? `85% 확률로 ${odds.p85} 안에 끝나요` : '6개월 안에 끝나기 어려워요';
  return (
    <span className={cx(s.odds, className)} data-tone={oddsTone(odds.onTime)} {...tip(detail, { side: 'top' })} {...rest}>
      {label}
    </span>
  );
}

/* ───────── priority */

const PRIORITY_LABEL = { 0: '없음', 1: '낮음', 2: '보통', 3: '높음' } as const;
const PRIORITY_INK = { 0: 'var(--text-3)', 1: 'var(--info)', 2: 'var(--warn)', 3: 'var(--danger)' } as const;

export type PriorityPillProps = Omit<ComponentProps<'span'>, 'children'> & {
  /** 0 없음 · 1 낮음 · 2 보통 · 3 높음. */
  p: 0 | 1 | 2 | 3;
  /** Full ink and medium weight: the value being proposed. */
  strong?: boolean;
  /** Text in place of the Korean priority name. */
  label?: ReactNode;
};

/** Priority as plain text with a small flag in the priority's ink (no pill fill, no dot). */
export function PriorityPill({ p, strong, label, className, style, ...rest }: PriorityPillProps) {
  return (
    <span
      className={cx(s.pill, className)}
      data-strong={strong || undefined}
      style={{ '--tone': PRIORITY_INK[p], ...style } as CSSProperties}
      {...rest}
    >
      <Icon name="flag" size={12} className={s.pillFlag} />
      {label ?? PRIORITY_LABEL[p]}
    </span>
  );
}

/* ───────── Jev */

export type JevMarkProps = Omit<ComponentProps<'span'>, 'children'> & {
  /** 13px (`sm`, inline) or 16px (`md`, dialog titles). */
  size?: 'sm' | 'md';
};

/** Jev's mark: a small monochrome scale (Jev weighs decisions). Jev adds no colour of its own. */
export function JevMark({ size = 'md', className, ...rest }: JevMarkProps) {
  return (
    <span className={cx(s.mark, className)} data-size={size} aria-hidden="true" {...rest}>
      <Icon name="scale" size={size === 'sm' ? 13 : 16} />
    </span>
  );
}

export type ConfidenceProps = Omit<ComponentProps<'span'>, 'children'> & {
  /** How sure Jev is, 0–1. */
  value: number;
  /** Drawn in full ink. Defaults to `value >= 0.8`. */
  sure?: boolean;
};

/** Jev's confidence in a suggestion: a short bar and the percentage, "Jev 확신도 72%" in the tooltip. */
export function Confidence({ value, sure, className, ...rest }: ConfidenceProps) {
  const pct = Math.round(value * 100);
  return (
    <span
      className={cx(s.conf, className)}
      data-sure={(sure ?? value >= 0.8) || undefined}
      {...tip(`Jev 확신도 ${pct}%`, { side: 'top' })}
      {...rest}
    >
      <span className={s.confTrack} aria-hidden="true">
        <span className={s.confBar} style={{ width: `${pct}%` }} />
      </span>
      {pct}%
    </span>
  );
}
