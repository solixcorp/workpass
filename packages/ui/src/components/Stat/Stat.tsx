import type { ComponentProps, ReactNode } from 'react';
import { cx } from '../../lib/cx';
import s from './Stat.module.css';

export interface StatProps extends Omit<ComponentProps<'div'>, 'children'> {
  label: ReactNode;
  value: ReactNode;
  /** Small muted line under the figure. */
  meta?: ReactNode;
  /** Optional icon at the end of the label row. */
  icon?: ReactNode;
}

/** A figure with its label: 13px label, 24px tabular value, 12px meta. */
export function Stat({ label, value, meta, icon, className, ...rest }: StatProps) {
  return (
    <div className={cx(s.stat, className)} {...rest}>
      <div className={s.statLabel}>
        <span>{label}</span>
        {icon}
      </div>
      <div className={s.statValue}>{value}</div>
      {meta && <div className={s.statMeta}>{meta}</div>}
    </div>
  );
}
