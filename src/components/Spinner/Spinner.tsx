import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Spinner.module.css';

export type SpinnerProps = ComponentProps<'span'> & {
  /** What is loading, for screen readers (default 불러오는 중). */
  label?: string;
};

/**
 * 16px ring in currentColor, the one looping animation (only while something is loading).
 * It announces itself as a status; pass `aria-hidden` when a nearby label already says it.
 */
export function Spinner({ label = '불러오는 중', className, ...rest }: SpinnerProps) {
  const hidden = rest['aria-hidden'] === true || rest['aria-hidden'] === 'true';
  return <span className={cx(s.spinner, className)} role={hidden ? undefined : 'status'} aria-label={hidden ? undefined : label} {...rest} />;
}
