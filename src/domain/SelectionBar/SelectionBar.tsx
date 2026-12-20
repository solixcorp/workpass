'use client';

import { useEffect, type ComponentProps, type ReactNode, type Ref } from 'react';
import { Button } from '../../components/Button/Button';
import { tip } from '../../components/Tooltip/Tooltip';
import { Icon, type IconName } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './SelectionBar.module.css';

export type SelectionBarProps = Omit<ComponentProps<'div'>, 'children'> & {
  /** `inline`: a strip at the foot of a panel. `floating`: the pill a <SelectionBarDock> holds over a list. */
  variant: 'inline' | 'floating';
  /** How many are picked. */
  count: number;
  /** What the toolbar acts on, for screen readers (`고른 작업`). */
  label: string;
  /** Many actions: drops to icons sooner when the column is narrow. */
  full?: boolean;
  /** 선택 해제 (the app also clears on Esc). */
  onClear: () => void;
  /** The <SelectionBarButton>s (and any menus they open). */
  children: ReactNode;
};

/**
 * The frame every selection bar shares: how many are picked, the actions, and 선택 해제 (Esc).
 * In a narrow column the floating bar keeps the count and ✕ and shows its actions as icons.
 */
export function SelectionBar({ variant, count, label, full = false, onClear, children, className, ...rest }: SelectionBarProps) {
  return (
    <div className={cx(s.bar, className)} data-variant={variant} data-full={full || undefined} role="toolbar" aria-label={label} {...rest}>
      <span className={s.count}>
        <strong>{count}</strong>개 선택
      </span>
      <span className={s.actions}>{children}</span>
      <button type="button" className={s.clear} onClick={onClear} aria-label="선택 해제">
        <span className={s.label}>선택 해제</span>
        <kbd>Esc</kbd>
        <Icon name="x" size={14} className={s.clearX} />
      </button>
    </div>
  );
}

export interface SelectionBarButtonProps {
  ref?: Ref<HTMLButtonElement>;
  icon: IconName;
  /** The word on the button (`완료`); hidden where it does not fit. */
  label: string;
  /** The full name, for the tooltip and screen readers, when `label` is short (`삭제` → `휴지통으로 옮기기`). */
  name?: string;
  /** Its shortcut, shown in the tooltip (`T`, `⌘↵`). */
  kbd?: string;
  /** A short line in the tooltip: why it is off, or that it acts on some of them only. */
  note?: string | null;
  danger?: boolean;
  disabled?: boolean;
  /** A menu button: shows a caret, and whether its menu is open. */
  open?: boolean;
  onClick: () => void;
}

/**
 * One action of a selection bar. The tooltip names it with its key, so the bar teaches the
 * shortcuts; where the words do not fit (phones) it is the icon alone.
 */
export function SelectionBarButton({ ref, icon, label, name, kbd, note, danger = false, disabled = false, open, onClick }: SelectionBarButtonProps) {
  const menu = open !== undefined;
  return (
    <Button
      ref={ref}
      variant={danger ? 'dangerGhost' : 'outline'}
      size="sm"
      className={s.action}
      aria-label={name ?? label}
      aria-haspopup={menu ? 'menu' : undefined}
      aria-expanded={menu ? open : undefined}
      data-active={menu ? open : undefined}
      disabled={disabled}
      onClick={onClick}
      {...tip(!open && (name ?? label), { side: 'top', kbd: disabled ? undefined : kbd, meta: note })}
    >
      <Icon name={icon} size={14} />
      <span className={s.label}>{label}</span>
      {menu && <Icon name="chevronDown" size={13} className={s.caret} />}
    </Button>
  );
}

/**
 * Pins a floating selection bar to the bottom of the main column (offset by the `--sb` sidebar
 * width), with room under the list so it never covers the last rows. While it is up,
 * `body[data-dock]` is set and the <ToastStack> moves above it.
 */
export function SelectionBarDock({ children }: { children: ReactNode }) {
  useEffect(() => {
    document.body.dataset.dock = 'true';
    return () => {
      delete document.body.dataset.dock;
    };
  }, []);
  return (
    <>
      <div className={s.spacer} aria-hidden="true" />
      <div className={s.dock}>{children}</div>
    </>
  );
}
