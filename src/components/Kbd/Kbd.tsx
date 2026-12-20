import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Kbd.module.css';

/** A keyboard key (the global <kbd> look from base.css). */
export function Kbd({ className, ...rest }: ComponentProps<'kbd'>) {
  return <kbd className={className} {...rest} />;
}

/** Several keys side by side: <KbdGroup><Kbd>⌘</Kbd><Kbd>K</Kbd></KbdGroup>. */
export function KbdGroup({ className, ...rest }: ComponentProps<'span'>) {
  return <span className={cx(s.kbdGroup, className)} {...rest} />;
}
