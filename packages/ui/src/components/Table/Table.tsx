import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Table.module.css';

/** Hairlines above and below, horizontal scroll when the table is wider than its column. */
export function TableWrap({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.tableWrap, className)} {...rest} />;
}

/** Plain data table, 13px. Use native <thead>/<tbody> with TableRow, TableHead and TableCell. */
export function Table({ className, ...rest }: ComponentProps<'table'>) {
  return <table className={cx(s.table, className)} {...rest} />;
}

/** Row with a hairline under it; body rows tint on hover. */
export function TableRow({ className, ...rest }: ComponentProps<'tr'>) {
  return <tr className={cx(s.tr, className)} {...rest} />;
}

/** Header cell: 12px/500 muted. */
export function TableHead({ className, ...rest }: ComponentProps<'th'>) {
  return <th className={cx(s.th, className)} {...rest} />;
}

export function TableCell({ className, ...rest }: ComponentProps<'td'>) {
  return <td className={cx(s.td, className)} {...rest} />;
}
