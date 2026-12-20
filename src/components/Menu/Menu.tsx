'use client';

import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Menu.module.css';

export type MenuItemProps = ComponentProps<'button'> & {
  /** Keyboard-highlighted (arrow keys), same look as hover. */
  active?: boolean;
  /** The current choice: medium weight, full-ink icon. */
  selected?: boolean;
  /** `danger` for destructive items (red text, red hover). */
  tone?: 'danger';
  asChild?: boolean;
};

/**
 * 36px menu row for popovers and context menus. Icons inside are muted; a <MenuHint> goes last.
 */
export function MenuItem({ active, selected, tone, className, asChild, type, ...rest }: MenuItemProps) {
  const props = {
    className: cx(s.menuItem, className),
    'data-active': active ? 'true' : undefined,
    'data-selected': selected ? 'true' : undefined,
    'data-tone': tone,
    ...rest,
  };
  if (asChild) return <Slot {...props} />;
  return <button type={type ?? 'button'} {...props} />;
}

/** Right-aligned shortcut or meta text inside a MenuItem. */
export function MenuHint({ className, ...rest }: ComponentProps<'span'>) {
  return <span className={cx(s.menuHint, className)} {...rest} />;
}

/** Hairline between groups of menu items. */
export function MenuSeparator({ className, ...rest }: ComponentProps<'div'>) {
  return <div role="separator" className={cx(s.menuSep, className)} {...rest} />;
}

/** 12px muted group label inside a menu. */
export function MenuLabel({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.menuTitle, className)} {...rest} />;
}
