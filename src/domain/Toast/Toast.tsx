'use client';

import type { ComponentProps, ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Button, IconButton } from '../../components/Button/Button';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './Toast.module.css';

/** `success` and `error` add a small icon in their colour; `default` is the message alone. */
export type ToastTone = 'default' | 'success' | 'error';

export interface ToastAction {
  label: ReactNode;
  /** Runs, then the toast closes (through `onDismiss`). */
  onClick: () => void;
}

export type ToastProps = Omit<ComponentProps<'div'>, 'children'> & {
  /** One plain sentence: what just happened (`작업 3개를 휴지통으로 옮겼어요`). */
  message: ReactNode;
  tone?: ToastTone;
  /** The main action, a small primary button (`되돌리기`). */
  action?: ToastAction;
  /** A quieter second action, shown before the main one (`보기`). */
  secondary?: ToastAction;
  /** Closes it: the ✕ button, and after either action. Without it there is no ✕. */
  onDismiss?: () => void;
  /** Label of the ✕ button. */
  closeLabel?: string;
};

/** One toast: a quiet floating card with a message, up to two actions and ✕. Put it in a <ToastStack>. */
export function Toast({ message, tone, action, secondary, onDismiss, closeLabel = '닫기', className, ...rest }: ToastProps) {
  return (
    <div className={cx(s.toast, className)} data-tone={tone} {...rest}>
      {tone === 'error' && (
        <span className={s.toastIcon}>
          <Icon name="alertCircle" size={16} />
        </span>
      )}
      {tone === 'success' && (
        <span className={s.toastIcon}>
          <Icon name="checkCircle" size={16} />
        </span>
      )}
      <span className={s.toastMsg}>{message}</span>
      {secondary && (
        <Button
          variant="ghost"
          size="xs"
          className={s.toastAction}
          onClick={() => {
            secondary.onClick();
            onDismiss?.();
          }}
        >
          {secondary.label}
        </Button>
      )}
      {action && (
        <Button
          variant="primary"
          size="xs"
          className={s.toastAction}
          onClick={() => {
            action.onClick();
            onDismiss?.();
          }}
        >
          {action.label}
        </Button>
      )}
      {onDismiss && (
        <IconButton className={s.toastClose} onClick={onDismiss} aria-label={closeLabel}>
          <Icon name="x" size={14} />
        </IconButton>
      )}
    </div>
  );
}

export type ToastStackProps = ComponentProps<'div'>;

/**
 * Where toasts appear: fixed at the bottom centre (full width on phones), in a portal on
 * document.body, announced politely to screen readers. It moves up while a <SelectionBarDock>
 * holds the bottom edge. Keep at most four; the newest goes last.
 */
export function ToastStack({ className, ...rest }: ToastStackProps) {
  if (typeof document === 'undefined') return null;
  return createPortal(<div className={cx(s.toaster, className)} aria-live="polite" {...rest} />, document.body);
}
