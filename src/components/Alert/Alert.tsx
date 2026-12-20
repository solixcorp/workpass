import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Alert.module.css';

export type AlertTone = 'danger' | 'warn' | 'ok' | 'info';

/**
 * Callout on a faint tint (no border, no edge stripe). An <Icon> as the first child sits in its
 * own column; the title takes the tone colour, the description stays muted.
 */
export function Alert({ tone, className, asChild, ...rest }: ComponentProps<'div'> & { tone?: AlertTone; asChild?: boolean }) {
  if (asChild) return <Slot className={cx(s.alert, className)} data-tone={tone} {...rest} />;
  return <div className={cx(s.alert, className)} data-tone={tone} {...rest} />;
}

export function AlertTitle({ className, asChild, ...rest }: ComponentProps<'div'> & { asChild?: boolean }) {
  if (asChild) return <Slot className={cx(s.alertTitle, className)} {...rest} />;
  return <div className={cx(s.alertTitle, className)} {...rest} />;
}

export function AlertDescription({ className, asChild, ...rest }: ComponentProps<'div'> & { asChild?: boolean }) {
  if (asChild) return <Slot className={cx(s.alertDescription, className)} {...rest} />;
  return <div className={cx(s.alertDescription, className)} {...rest} />;
}
