'use client';

import { useId, type ComponentProps, type ReactElement, type ReactNode } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './SettingRow.module.css';

export type SettingRowProps = Omit<ComponentProps<'div'>, 'title' | 'children'> & {
  /** What it sets, a short noun (`마감 알림`, `시간대`). */
  title: ReactNode;
  /** One or two plain sentences: what happens, or why it can't be changed now. */
  description?: ReactNode;
  /**
   * The control on the right: a Switch, a Select, a SegmentedControl, a Button. One element; it gets
   * `aria-labelledby` and `aria-describedby`, so a wrapper component must pass them on to its control.
   */
  control: ReactElement;
  /**
   * How the control is named. `title` (default): the title names it and the description describes
   * it, for a Switch or a Select. `own`: it keeps its own name and the title and description only
   * describe it, for a button whose text is the action (`연결하기`, `내보내기`).
   */
  controlName?: 'title' | 'own';
};

/**
 * One line of a settings list: the title and a muted description on the left, the control on the
 * right (it drops under the text when the column is narrow). Rows in a row are split by hairlines.
 */
export function SettingRow({ title, description, control, controlName = 'title', className, ...rest }: SettingRowProps) {
  const id = useId();
  const titleId = `${id}-title`;
  const descriptionId = description ? `${id}-description` : undefined;
  const wired =
    controlName === 'title'
      ? { 'aria-labelledby': titleId, 'aria-describedby': descriptionId }
      : { 'aria-describedby': [titleId, descriptionId].filter(Boolean).join(' ') };
  return (
    <div className={cx(s.row, className)} {...rest}>
      <div className={s.text}>
        <div id={titleId} className={s.title}>
          {title}
        </div>
        {description && (
          <div id={descriptionId} className={s.description}>
            {description}
          </div>
        )}
      </div>
      <div className={s.control}>
        <Slot {...wired}>{control}</Slot>
      </div>
    </div>
  );
}
