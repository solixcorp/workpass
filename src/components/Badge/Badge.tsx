import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Badge.module.css';

/** `default` is filled ink; `secondary` (also the look with no tone) is muted; the rest carry meaning. */
export type BadgeTone = 'default' | 'secondary' | 'outline' | 'danger' | 'warn' | 'ok' | 'info';

/**
 * Small 20px label: counts, states, odds. Colour only when the tone means something.
 * `asChild` puts the look on a button (a removable or toggleable chip).
 */
export function Badge({ tone, className, asChild, ...rest }: ComponentProps<'span'> & { tone?: BadgeTone; asChild?: boolean }) {
  if (asChild) return <Slot className={cx(s.badge, className)} data-tone={tone} {...rest} />;
  return <span className={cx(s.badge, className)} data-tone={tone} {...rest} />;
}

/** Muted meta chip (team names, "+3"). */
export function Chip({ className, ...rest }: ComponentProps<'span'>) {
  return <span className={cx(s.chip, className)} {...rest} />;
}
