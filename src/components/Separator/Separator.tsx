import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Separator.module.css';

/** 1px hairline; vertical = a 16px inline divider. */
export function Separator({ orientation = 'horizontal', className, ...rest }: ComponentProps<'div'> & { orientation?: 'horizontal' | 'vertical' }) {
  return <div role="none" data-orientation={orientation} className={cx(s.separator, className)} {...rest} />;
}
