'use client';

import { createContext, useContext, useId, useState, type ComponentProps, type CSSProperties, type ReactNode } from 'react';
import { cx } from '../../lib/cx';
import s from './RadioGroup.module.css';

interface GroupState {
  name: string;
  value: string | null;
  select: (value: string) => void;
  disabled: boolean;
  required: boolean;
}

const GroupContext = createContext<GroupState | null>(null);

export type RadioGroupProps = Omit<ComponentProps<'div'>, 'defaultValue' | 'onChange' | 'role'> & {
  /** The chosen value (controlled): pass it with `onValueChange`. `null` when nothing is chosen yet. */
  value?: string | null;
  /** The value chosen at first (uncontrolled). */
  defaultValue?: string | null;
  /** Called with the radio's `value` when another one is chosen. */
  onValueChange?: (value: string) => void;
  /** The inputs' `name`, for a plain <form>. Made up when left out. */
  name?: string;
  /** Lay the radios out in a row (short choices without descriptions). */
  inline?: boolean;
  /** Every radio can't be chosen. */
  disabled?: boolean;
  /** One must be chosen before the form is sent. */
  required?: boolean;
};

/**
 * One choice out of a few, each visible with its consequence (권한: 보기 · 편집 · 관리). Native radio
 * inputs: ↑↓ ← → move and choose, Tab goes to the chosen one. Name it with `aria-label` or
 * `aria-labelledby`.
 */
export function RadioGroup({
  value: valueProp,
  defaultValue = null,
  onValueChange,
  name,
  inline = false,
  disabled = false,
  required = false,
  className,
  ...rest
}: RadioGroupProps) {
  const [own, setOwn] = useState(defaultValue);
  const value = valueProp === undefined ? own : valueProp;
  const made = useId();
  const state: GroupState = {
    name: name ?? made,
    value,
    disabled,
    required,
    select: (next) => {
      if (next === value) return;
      setOwn(next);
      onValueChange?.(next);
    },
  };
  return (
    <GroupContext.Provider value={state}>
      <div
        role="radiogroup"
        aria-disabled={disabled || undefined}
        aria-required={required || undefined}
        className={cx(s.group, className)}
        data-inline={inline ? 'true' : undefined}
        {...rest}
      />
    </GroupContext.Provider>
  );
}

export type RadioProps = Omit<ComponentProps<'input'>, 'type' | 'value' | 'checked' | 'defaultChecked' | 'name' | 'children'> & {
  /** What choosing it sets. */
  value: string;
  /** The choice, short (`편집`). */
  label: ReactNode;
  /** One plain sentence on what it means (`작업을 만들고 고칠 수 있어요`). */
  description?: ReactNode;
  /** On the row (the whole row is the click target); other props go to the <input>. */
  className?: string;
  style?: CSSProperties;
};

/** One choice in a RadioGroup: a round mark, the label, and an optional muted line under it. */
export function Radio({ value, label, description, disabled, className, style, onChange, ...rest }: RadioProps) {
  const group = useContext(GroupContext);
  const id = useId();
  if (!group) throw new Error('<Radio> must be inside <RadioGroup>');
  const off = group.disabled || !!disabled;
  return (
    <label className={cx(s.option, className)} style={style} data-disabled={off ? 'true' : undefined}>
      <input
        type="radio"
        className={s.radio}
        name={group.name}
        value={value}
        checked={group.value === value}
        disabled={off}
        required={group.required}
        aria-labelledby={`${id}-label`}
        aria-describedby={description ? `${id}-description` : undefined}
        onChange={(e) => {
          onChange?.(e);
          if (e.target.checked) group.select(value);
        }}
        {...rest}
      />
      <span className={s.text}>
        <span id={`${id}-label`} className={s.label}>
          {label}
        </span>
        {description && (
          <span id={`${id}-description`} className={s.description}>
            {description}
          </span>
        )}
      </span>
    </label>
  );
}
