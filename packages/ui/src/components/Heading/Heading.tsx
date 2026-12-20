import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Heading.module.css';

export type HeadingProps = ComponentProps<'h2'> & {
  /** `page`: 20px/600 heading of a top-level page section. `section`: 15px/600 block heading. */
  size?: 'page' | 'section';
  asChild?: boolean;
};

/** Section heading. Renders an <h2>; use `asChild` for another level. */
export function Heading({ size = 'page', className, asChild, ...rest }: HeadingProps) {
  const cls = cx(size === 'page' ? s.pageSection : s.sectionTitle, className);
  if (asChild) return <Slot className={cls} {...rest} />;
  return <h2 className={cls} {...rest} />;
}
