'use client';

import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Switch.module.css';

export type SwitchProps = Omit<ComponentProps<'button'>, 'onChange' | 'role'> & {
  checked: boolean;
  onChange: (checked: boolean) => void;
  /** Accessible name; leave it out only when `aria-labelledby` names the switch. */
  label?: string;
};

/** On/off toggle (role="switch"). Monochrome: the primary ink when on. */
export function Switch({ checked, onChange, label, className, onClick, ...rest }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      className={cx(s.switch, className)}
      onClick={(e) => {
        onClick?.(e);
        if (!e.defaultPrevented) onChange(!checked);
      }}
      {...rest}
    />
  );
}
