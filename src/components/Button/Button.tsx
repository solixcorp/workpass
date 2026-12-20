'use client';

import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Button.module.css';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'dangerGhost' | 'link' | 'plain';
export type ButtonSize = 'xs' | 'sm' | 'md' | 'lg';

export interface ButtonStyleProps {
  /** `primary` (default) is the one main action; `plain` is the bare pill with no fill. */
  variant?: ButtonVariant;
  /** 24 / 30 / 36 (default) / 40 px tall. */
  size?: ButtonSize;
  /** Round, icon-only: as wide as it is tall. Give it an `aria-label`. */
  icon?: boolean;
  /** Full width. */
  block?: boolean;
  className?: string;
}

/** Class string for a button look, for elements that cannot be a <Button> (or use `asChild`). */
export function buttonClass({ variant = 'primary', size = 'md', icon = false, block = false, className }: ButtonStyleProps = {}): string {
  return cx(s.btn, variant !== 'plain' && s[variant], size !== 'md' && s[size], icon && s.icon, block && s.block, className);
}

export type ButtonProps = ComponentProps<'button'> &
  ButtonStyleProps & {
    /** Put the button look on the single child instead (a link, a label). */
    asChild?: boolean;
  };

/**
 * A pill button. `type="button"` unless you say otherwise, so pass `type="submit"` in forms.
 * A <kbd> inside is tinted to match: `<Button>새 작업 <kbd>N</kbd></Button>`.
 */
export function Button({ variant, size, icon, block, className, asChild, type, ...rest }: ButtonProps) {
  const cls = buttonClass({ variant, size, icon, block, className });
  if (asChild) return <Slot className={cls} {...rest} />;
  return <button type={type ?? 'button'} className={cls} {...rest} />;
}

export type IconButtonProps = ComponentProps<'button'> & {
  /** Pressed look, e.g. while its menu is open. */
  active?: boolean;
  asChild?: boolean;
};

/** Compact 30px ghost button for a single icon (row actions, panel headers). Needs an `aria-label`. */
export function IconButton({ active, className, asChild, type, ...rest }: IconButtonProps) {
  const props = { className: cx(s.iconBtn, className), 'data-active': active ? 'true' : undefined, ...rest };
  if (asChild) return <Slot {...props} />;
  return <button type={type ?? 'button'} {...props} />;
}

/** Class string for the IconButton look. */
export function iconButtonClass(className?: string): string {
  return cx(s.iconBtn, className);
}

export type TextLinkProps = ComponentProps<'a'> & { asChild?: boolean };

/** Inline text link: no colour change, underline on hover. Use `asChild` to wrap a router link. */
export function TextLink({ className, asChild, ...rest }: TextLinkProps) {
  if (asChild) return <Slot className={cx(s.link, className)} {...rest} />;
  return <a className={cx(s.link, className)} {...rest} />;
}
