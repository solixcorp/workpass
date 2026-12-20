'use client';

import { useId, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactElement } from 'react';
import { Slot } from '../../lib/Slot';
import { ContextMenu, type ContextMenuEntry } from './ContextMenu';

export interface DropdownMenuProps {
  /**
   * The button that opens it: one element that takes a ref, such as an <IconButton> or a <Button>.
   * It gets `aria-haspopup`, `aria-expanded`, `aria-controls` and, on an IconButton, the pressed look
   * while the menu is open. Give an icon-only one an `aria-label`.
   */
  children: ReactElement;
  /** The menu's accessible name (`“디자인 시안” 메뉴`, `정렬`). */
  label: string;
  /**
   * What it holds, the same entries as a ContextMenu: items, `'sep'`, `{ title }` labels and one level
   * of submenus. A function is called only while the menu is open.
   */
  entries: ContextMenuEntry[] | (() => ContextMenuEntry[]);
  /** Line up with the button's left (`start`, default) or right (`end`) edge. */
  align?: 'start' | 'end';
  /** Width of the menu in px (default 248). */
  width?: number;
  /** Called when it opens and when it closes, e.g. to keep the row it belongs to highlighted. */
  onOpenChange?: (open: boolean) => void;
}

type Opening = 'menu' | 'first' | 'last';

/**
 * A menu that hangs from a button (⋯ 더 보기, 정렬, 보기 옵션). It is a ContextMenu placed under its
 * button, so the items, keys and submenus are the same, and a task's ⋯ button can reuse the entries
 * of its right-click menu. Opening from the keyboard (Enter, Space, ↓) highlights the first item, ↑
 * the last; Esc, Tab or a choice closes it and gives focus back to the button.
 */
export function DropdownMenu({ children, label, entries, align = 'start', width, onOpenChange }: DropdownMenuProps) {
  const anchor = useRef<HTMLElement>(null);
  const menuId = useId();
  const [open, setOpen] = useState<Opening | null>(null);

  const show = (how: Opening) => {
    setOpen(how);
    onOpenChange?.(true);
  };
  const hide = () => {
    setOpen(null);
    onOpenChange?.(false);
  };

  return (
    <>
      <Slot
        ref={anchor}
        aria-haspopup="menu"
        aria-expanded={open !== null}
        aria-controls={open ? menuId : undefined}
        data-active={open ? 'true' : undefined}
        onClick={(e: MouseEvent<HTMLElement>) => {
          if (e.defaultPrevented) return;
          if (open) {
            hide();
            // The press on the button closed the menu: focus stays on the button, also where pressing does not focus it.
            anchor.current?.focus({ preventScroll: true });
            return;
          }
          // detail 0: Enter or Space, not a pointer.
          show(e.detail === 0 ? 'first' : 'menu');
        }}
        onKeyDown={(e: KeyboardEvent<HTMLElement>) => {
          if (e.defaultPrevented || open || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
          e.preventDefault();
          // The arrow belongs to the button now, not to a list around it.
          e.stopPropagation();
          show(e.key === 'ArrowDown' ? 'first' : 'last');
        }}
      >
        {children}
      </Slot>
      {open && (
        <ContextMenu
          id={menuId}
          anchor={anchor}
          align={align}
          initialFocus={open}
          label={label}
          entries={typeof entries === 'function' ? entries() : entries}
          width={width}
          onClose={hide}
        />
      )}
    </>
  );
}
