import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Text.module.css';

/** One line, cut with an ellipsis (min-width 0, so it can shrink inside flex rows). */
export function Truncate({ className, ...rest }: ComponentProps<'span'>) {
  return <span className={cx(s.truncate, className)} {...rest} />;
}
