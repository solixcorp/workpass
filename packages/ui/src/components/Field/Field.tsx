import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Field.module.css';

type AsChild = { asChild?: boolean };

/** Vertical stack of label · control · help, 8px apart. */
export function Field({ className, asChild, ...rest }: ComponentProps<'div'> & AsChild) {
  if (asChild) return <Slot className={cx(s.field, className)} {...rest} />;
  return <div className={cx(s.field, className)} {...rest} />;
}

/** 13px/500 field label. Renders a <label>; use `asChild` for a span or heading. */
export function Label({ className, asChild, ...rest }: ComponentProps<'label'> & AsChild) {
  if (asChild) return <Slot className={cx(s.label, className)} {...rest} />;
  return <label className={cx(s.label, className)} {...rest} />;
}

/**
 * 12px helper text under a field. Renders a <p>. `tone="danger"` for the message that says why the
 * field is invalid (pair it with `invalid` on the field and `aria-describedby`).
 */
export function HelpText({ className, asChild, tone, ...rest }: ComponentProps<'p'> & AsChild & { tone?: 'danger' }) {
  if (asChild) return <Slot className={cx(s.help, className)} data-tone={tone} {...rest} />;
  return <p className={cx(s.help, className)} data-tone={tone} {...rest} />;
}
