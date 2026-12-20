'use client';

import { useEffect, useId, useRef, type ComponentProps, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import { Button, IconButton } from '../Button/Button';
import s from './Modal.module.css';

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  children: ReactNode;
  /** Actions row, right-aligned (put the main action last). */
  footer?: ReactNode;
  /** Max width in px (default 560). On phones the dialog is a bottom sheet at full width. */
  width?: number;
  /** Optional element before the title. */
  icon?: ReactNode;
  /** Optional muted line under the title. */
  description?: ReactNode;
  /** Accessible name when there is no visible title. */
  'aria-label'?: string;
  /** Label of the ✕ button. */
  closeLabel?: string;
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"]), [contenteditable="true"]';

function focusables(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.getClientRects().length > 0);
}

/**
 * Dialog in a portal over a flat backdrop. Escape and a press on the backdrop close it.
 * Without a title there is no header row (and no ✕), only the body.
 *
 * Focus: opening moves it into the dialog (a field with `autoFocus` keeps it; otherwise the dialog
 * itself takes it, without a ring), Tab and Shift+Tab cycle inside, and closing hands it back to
 * whatever had it before, unless the app has already put it somewhere else.
 */
export function Modal({ open, onClose, title, children, footer, width, icon, description, closeLabel = '닫기', ...aria }: ModalProps) {
  const titleId = useId();
  const box = useRef<HTMLDivElement>(null);
  // Who had focus when it opened. Read while rendering the opening: a child's autoFocus takes focus
  // during the commit, before any effect of this component runs.
  const opener = useRef<HTMLElement | null>(null);
  const shown = useRef(false);
  if (open && !shown.current && typeof document !== 'undefined') {
    opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }

  useEffect(() => {
    shown.current = open;
    if (!open) return;
    const before = opener.current;
    const el = box.current;
    if (el && !el.contains(document.activeElement)) el.focus({ preventScroll: true });
    return () => {
      const now = document.activeElement;
      const lost = !now || now === document.body || !now.isConnected || !!el?.contains(now);
      if (before?.isConnected && lost) before.focus({ preventScroll: true });
    };
  }, [open]);

  const trapTab = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const el = box.current;
    // Keys from a popover opened inside the dialog bubble here through React but live outside it.
    if (e.key !== 'Tab' || !el || !el.contains(e.target as Node)) return;
    const items = focusables(el);
    if (!items.length) {
      e.preventDefault();
      el.focus({ preventScroll: true });
      return;
    }
    const first = items[0]!;
    const last = items[items.length - 1]!;
    const active = document.activeElement;
    if (e.shiftKey && (active === first || active === el)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  };

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, [open, onClose]);

  if (!open || typeof document === 'undefined') return null;
  return createPortal(
    <div className={s.overlay} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div
        ref={box}
        className={s.modal}
        style={width ? { maxWidth: width } : undefined}
        role="dialog"
        aria-modal="true"
        tabIndex={-1}
        onKeyDown={trapTab}
        aria-labelledby={title ? titleId : undefined}
        aria-label={title ? undefined : aria['aria-label']}
      >
        {title && (
          <div className={s.modalHeader}>
            {icon}
            <h2 className={s.modalTitle} id={titleId}>
              {title}
            </h2>
            <IconButton style={{ marginLeft: 'auto' }} onClick={onClose} aria-label={closeLabel}>
              <Icon name="x" />
            </IconButton>
          </div>
        )}
        {title && description && <p className={s.modalDescription}>{description}</p>}
        <div className={s.modalBody}>{children}</div>
        {footer && <div className={s.modalFooter}>{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export interface ConfirmModalProps {
  open: boolean;
  title: string;
  body: ReactNode;
  /** Label of the red button (default 삭제). */
  confirmLabel?: string;
  cancelLabel?: string;
  onConfirm: () => void;
  onClose: () => void;
}

/** "Are you sure" dialog with a red confirm button, focused first. */
export function ConfirmModal({ open, title, body, confirmLabel = '삭제', cancelLabel = '취소', onConfirm, onClose }: ConfirmModalProps) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      width={420}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {cancelLabel}
          </Button>
          <Button
            variant="danger"
            autoFocus
            onClick={() => {
              onConfirm();
              onClose();
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className={s.confirmBody}>{body}</div>
    </Modal>
  );
}

/** The flat backdrop on its own, for dialogs that manage themselves (a command palette). */
export function ModalOverlay({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.overlay, className)} {...rest} />;
}

/** The dialog box on its own (radius, ring, shadow, bottom sheet on phones). */
export function ModalSurface({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.modal, className)} {...rest} />;
}
