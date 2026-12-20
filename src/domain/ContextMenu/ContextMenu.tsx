'use client';

import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { MenuHint, MenuItem, MenuLabel, MenuSeparator } from '../../components/Menu/Menu';
import { PopoverSurface } from '../../components/Popover/Popover';
import { Icon } from '../../icons/Icon';
import { markDismissPress } from '../../lib/dismiss';
import m from './ContextMenu.module.css';

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: ReactNode;
  /** The shortcut that does the same thing outside the menu, shown on the right (`⌘D`). */
  hint?: string;
  /** Pressing this key while the menu is open moves to the item (usually its shortcut letter). */
  key?: string;
  disabled?: boolean;
  danger?: boolean;
  /** In a choice submenu (우선순위, 프로젝트): whether this is the current value. */
  checked?: boolean;
  /** Extra content on the right, e.g. what a postpone option would push. */
  aside?: ReactNode;
  run?: () => void;
  /** A submenu, built only while it is open. */
  sub?: () => ContextMenuEntry[];
  subWidth?: number;
  /** In a submenu: opening it swaps the submenu for this panel (날짜 선택… shows a calendar). `close` shuts the menu. */
  panel?: (close: () => void) => ReactNode;
}

/** An item, a hairline (`'sep'`), or a muted group label (`{ title }`). */
export type ContextMenuEntry = ContextMenuItem | 'sep' | { title: string };

export interface ContextMenuProps {
  /** Where it opens (the pointer, in viewport pixels): right of and below it, flipped where it would not fit. */
  x?: number;
  y?: number;
  /**
   * Open under this element instead of at a point (the button it belongs to), flipped above where it
   * would not fit. Presses on it do not close the menu, and focus goes back to it when the menu closes.
   * DropdownMenu passes it.
   */
  anchor?: RefObject<HTMLElement | null>;
  /** With `anchor`: line up with its left (`start`, default) or right (`end`) edge. */
  align?: 'start' | 'end';
  /**
   * What has focus when it opens: the menu itself (default, nothing highlighted), or its first or
   * last item, for menus opened from the keyboard.
   */
  initialFocus?: 'menu' | 'first' | 'last';
  /** Id of the root menu, for the opener's `aria-controls`. */
  id?: string;
  /** The menu's accessible name (`“디자인 시안” 메뉴`). */
  label: string;
  entries: ContextMenuEntry[];
  /** Width of the root menu in px (default 248). A submenu takes its owner's `subWidth` (default 232). */
  width?: number;
  /** Called once when it closes, by a choice or by dismissal. Unmount it then. */
  onClose: () => void;
}

const isItem = (e: ContextMenuEntry): e is ContextMenuItem => typeof e === 'object' && 'id' in e;
const itemsOf = (entries: ContextMenuEntry[]) => entries.filter(isItem);

/** The next enabled item after `from` going `dir` (wrapping); `from` -1 starts at an end. -1 when none. */
function step(items: ContextMenuItem[], from: number, dir: 1 | -1): number {
  const n = items.length;
  const start = from < 0 ? (dir === 1 ? -1 : n) : from;
  for (let k = 1; k <= n; k++) {
    const i = (((start + dir * k) % n) + n) % n;
    if (!items[i]!.disabled) return i;
  }
  return -1;
}

/** The letter or digit pressed; with a Korean (IME) layout the physical key, so `T` still finds 오늘로. */
function pressedChar(e: KeyboardEvent): string | null {
  if (/^[a-z0-9]$/i.test(e.key)) return e.key.toLowerCase();
  return /^(?:Key|Digit)([A-Z0-9])$/.exec(e.code)?.[1]?.toLowerCase() ?? null;
}

type Pos = { left: number; top: number };

/**
 * A menu opened at a point (right-click), or under an `anchor` (see DropdownMenu). Keys: ↑↓ Home End move, → opens a submenu and ← closes it,
 * Enter or Space runs, Esc or Tab closes, a letter jumps to the item with that shortcut. It takes
 * keys in the capture phase and stops them, so the list's own shortcuts never act behind it. Closes
 * on a press outside (marked with markDismissPress, so the list under it does not also act), a scroll,
 * a resize or leaving the window; focus goes back where it was. The root carries `data-context-menu`
 * so other key handlers can tell a menu has the keys.
 */
export function ContextMenu({ x = 0, y = 0, anchor, align = 'start', initialFocus = 'menu', id, label, entries, width = 248, onClose }: ContextMenuProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const subRef = useRef<HTMLDivElement>(null);
  const [rootPos, setRootPos] = useState<Pos | null>(null);
  const [subPos, setSubPos] = useState<Pos | null>(null);
  /** The root item whose submenu is open. */
  const [subOf, setSubOf] = useState<string | null>(null);
  /** The submenu item whose panel replaced the submenu. */
  const [swap, setSwap] = useState<string | null>(null);
  /** Where the keys move: 0 = the menu, 1 = its open submenu. */
  const [level, setLevel] = useState<0 | 1>(0);
  /** The highlighted item of each level (-1 = none). */
  const [active, setActive] = useState<[number, number]>(() => [
    initialFocus === 'menu' ? -1 : step(itemsOf(entries), -1, initialFocus === 'first' ? 1 : -1),
    -1,
  ]);
  const hoverTimer = useRef(0);
  /** The last highlight came from the keys (scroll it into view) rather than the pointer (leave the list still). */
  const byKeys = useRef(initialFocus !== 'menu');
  const closed = useRef(false);
  // The row that was right-clicked (or focused) gets focus back when the menu closes.
  const [returnTo] = useState(() => (typeof document === 'undefined' ? null : (document.activeElement as HTMLElement | null)));

  const rootItems = itemsOf(entries);
  const subItem = subOf ? (rootItems.find((i) => i.id === subOf && i.sub && !i.disabled) ?? null) : null;
  const subEntries = subItem?.sub?.() ?? [];
  const subItems = itemsOf(subEntries);

  const close = (restore: boolean) => {
    if (closed.current) return;
    closed.current = true;
    window.clearTimeout(hoverTimer.current);
    // A menu on a button gives focus back to the button, even where pressing it did not focus it (Safari).
    const back = anchor?.current ?? returnTo;
    if (restore && back && back !== document.body && back.isConnected) back.focus({ preventScroll: true });
    onClose();
  };
  const panelItem = swap ? subItems.find((i) => i.id === swap && i.panel) : undefined;
  const panel = panelItem?.panel?.(() => close(true)) ?? null;

  const showSub = (id: string | null) => {
    setSubOf(id);
    setSwap(null);
  };

  const openSub = (item: ContextMenuItem) => {
    window.clearTimeout(hoverTimer.current);
    showSub(item.id);
    setLevel(1);
    setActive((a) => [a[0], step(itemsOf(item.sub?.() ?? []), -1, 1)]);
  };

  const activate = (lvl: 0 | 1, i: number) => {
    const item = (lvl === 0 ? rootItems : subItems)[i];
    if (!item || item.disabled) return;
    if (lvl === 0 && item.sub) return openSub(item);
    if (lvl === 1 && item.panel) {
      setSwap(item.id);
      return;
    }
    close(true);
    item.run?.();
  };

  const highlight = (lvl: 0 | 1, i: number) => setActive((a) => (lvl === 0 ? [i, a[1]] : [a[0], i]));

  const hover = (lvl: 0 | 1, i: number, item: ContextMenuItem) => {
    // Brushing past the owner of an open calendar must not pull focus out of its date field.
    if (lvl === 0 && swap && item.id === subOf) return;
    byKeys.current = false;
    setLevel(lvl);
    highlight(lvl, i);
    window.clearTimeout(hoverTimer.current);
    if (lvl === 1) return;
    const want = item.sub ? item.id : null;
    if (want === subOf) return;
    // A short wait, so cutting across a neighbour on the way into an open submenu does not swap it.
    hoverTimer.current = window.setTimeout(
      () => {
        showSub(want);
        setActive((a) => [a[0], -1]);
      },
      subOf ? 180 : 80,
    );
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopImmediatePropagation();
      close(true);
      return;
    }
    // The calendar's field and day buttons keep their own keys.
    if (panel && e.target instanceof Node && subRef.current?.contains(e.target)) return;
    // Everything else belongs to the menu: the list's shortcuts must not act behind it.
    e.stopImmediatePropagation();
    if (e.metaKey || e.ctrlKey || e.altKey || e.isComposing) return;
    byKeys.current = true;
    const items = level === 0 ? rootItems : panel ? [] : subItems;
    const cur = active[level];
    const moveTo = (i: number) => {
      if (i < 0) return;
      highlight(level, i);
      // Moving off the item that owns the open submenu closes it.
      if (level === 0 && subOf && items[i]!.id !== subOf) showSub(null);
    };
    switch (e.key) {
      case 'ArrowDown':
      case 'ArrowUp':
        e.preventDefault();
        moveTo(step(items, cur, e.key === 'ArrowDown' ? 1 : -1));
        return;
      case 'Home':
      case 'End':
        e.preventDefault();
        moveTo(step(items, -1, e.key === 'Home' ? 1 : -1));
        return;
      case 'ArrowRight': {
        e.preventDefault();
        const item = level === 0 ? items[cur] : undefined;
        if (item?.sub && !item.disabled) openSub(item);
        return;
      }
      case 'ArrowLeft':
        e.preventDefault();
        if (level === 1) {
          setLevel(0);
          showSub(null);
          setActive((a) => [a[0], -1]);
        }
        return;
      case 'Enter':
      case ' ':
        e.preventDefault();
        if (cur >= 0) activate(level, cur);
        return;
      case 'Tab':
        e.preventDefault();
        close(true);
        return;
    }
    const ch = pressedChar(e);
    if (!ch || !items.length) return;
    e.preventDefault();
    for (let k = 1; k <= items.length; k++) {
      const i = (cur + k + items.length) % items.length;
      const it = items[i]!;
      if (!it.disabled && (it.key === ch || it.label.toLowerCase().startsWith(ch))) return moveTo(i);
    }
  };

  // The listeners below are added once; they call whatever this render's handlers are.
  const latest = useRef({ onKey, close });
  useLayoutEffect(() => {
    latest.current = { onKey, close };
  });

  useEffect(() => {
    // A press on the anchor is its own: the button that opened the menu closes it itself.
    const inside = (t: EventTarget | null) =>
      t instanceof Node && (!!rootRef.current?.contains(t) || !!subRef.current?.contains(t) || !!anchor?.current?.contains(t));
    const onKeyDown = (e: KeyboardEvent) => latest.current.onKey(e);
    const onDown = (e: PointerEvent) => {
      if (inside(e.target)) return;
      // The press only closes the menu: the list under it must not also drop its picks.
      markDismissPress(e);
      latest.current.close(false);
    };
    const onScroll = (e: Event) => {
      if (!inside(e.target)) latest.current.close(false);
    };
    const onLeave = () => latest.current.close(false);
    window.addEventListener('keydown', onKeyDown, true);
    document.addEventListener('pointerdown', onDown, true);
    window.addEventListener('scroll', onScroll, true);
    window.addEventListener('resize', onLeave);
    window.addEventListener('blur', onLeave);
    return () => {
      window.removeEventListener('keydown', onKeyDown, true);
      document.removeEventListener('pointerdown', onDown, true);
      window.removeEventListener('scroll', onScroll, true);
      window.removeEventListener('resize', onLeave);
      window.removeEventListener('blur', onLeave);
      window.clearTimeout(hoverTimer.current);
    };
  }, []);

  // Right and below the pointer; the other side where it would not fit. With an anchor: under it,
  // 6px away like a Popover, above it where there is no room below.
  useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    const a = anchor?.current?.getBoundingClientRect();
    if (a) {
      const left = Math.max(8, Math.min(align === 'end' ? a.right - w : a.left, window.innerWidth - w - 8));
      let top = a.bottom + 6;
      if (top + h > window.innerHeight - 8 && a.top - h - 6 >= 8) top = a.top - h - 6;
      setRootPos({ left, top: Math.max(8, Math.min(top, window.innerHeight - h - 8)) });
      return;
    }
    const left = x + w > window.innerWidth - 8 ? Math.max(8, x - w) : x;
    let top = y;
    if (top + h > window.innerHeight - 8) top = y - h >= 8 ? y - h : Math.max(8, window.innerHeight - h - 8);
    setRootPos({ left, top });
  }, [x, y, anchor, align]);

  // Beside the item that opened it, its first row level with that item; re-placed when a panel swaps in.
  useLayoutEffect(() => {
    const el = subRef.current;
    if (!subOf || !el || !rootPos) {
      setSubPos(null);
      return;
    }
    const place = () => {
      const box = rootRef.current?.getBoundingClientRect();
      const owner = rootRef.current?.querySelector(`[data-menu-id="${subOf}"]`)?.getBoundingClientRect();
      if (!box || !owner) return;
      const w = el.offsetWidth;
      const h = el.offsetHeight;
      let left = box.right + 4;
      if (left + w > window.innerWidth - 8) left = Math.max(8, box.left - w - 4);
      const top = Math.max(8, Math.min(owner.top - 6, window.innerHeight - h - 8));
      setSubPos({ left, top });
    };
    place();
    const ro = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(place);
    ro?.observe(el);
    return () => ro?.disconnect();
  }, [subOf, rootPos]);

  // Focus follows the highlight (screen readers read the item); with none, the menu itself holds focus.
  const hasPanel = !!panel;
  useLayoutEffect(() => {
    if (!rootPos || (level === 1 && (!subPos || hasPanel))) return;
    const box = level === 0 ? rootRef.current : subRef.current;
    const i = active[level];
    const target = i >= 0 ? box?.querySelector<HTMLElement>(`[data-menu-idx="${i}"]`) : box;
    target?.focus({ preventScroll: i < 0 || !byKeys.current });
  }, [level, active, rootPos, subPos, hasPanel]);

  const render = (list: ContextMenuEntry[], lvl: 0 | 1) => {
    let idx = -1;
    return list.map((e, k) => {
      if (e === 'sep') return <MenuSeparator key={`sep-${k}`} />;
      if (!isItem(e)) {
        return (
          <MenuLabel key={`title-${k}`} role="presentation">
            {e.title}
          </MenuLabel>
        );
      }
      const i = ++idx;
      const owns = lvl === 0 && !!subItem && subItem.id === e.id;
      return (
        <MenuItem
          key={e.id}
          tabIndex={-1}
          role={e.checked === undefined ? 'menuitem' : 'menuitemradio'}
          aria-checked={e.checked}
          aria-haspopup={e.sub ? 'menu' : undefined}
          aria-expanded={e.sub ? owns : undefined}
          data-menu-idx={i}
          data-menu-id={e.id}
          active={(level === lvl && active[lvl] === i) || owns}
          selected={e.checked}
          tone={e.danger ? 'danger' : undefined}
          disabled={e.disabled}
          onMouseEnter={() => hover(lvl, i, e)}
          onClick={() => activate(lvl, i)}
        >
          {e.icon}
          <span className={m.label}>{e.label}</span>
          {e.aside}
          {e.checked && <Icon name="check" size={15} />}
          {e.hint && <MenuHint>{e.hint}</MenuHint>}
          {(e.sub || e.panel) && <Icon name="chevronRight" size={14} className={m.caret} />}
        </MenuItem>
      );
    });
  };

  if (typeof document === 'undefined') return null;
  return createPortal(
    <>
      <PopoverSurface
        ref={rootRef}
        id={id}
        className={m.menu}
        role="menu"
        aria-label={label}
        tabIndex={-1}
        // Lets other key handlers see that a menu has the keys, wherever it was opened from.
        data-context-menu=""
        style={{ width, left: rootPos?.left ?? -9999, top: rootPos?.top ?? -9999, visibility: rootPos ? 'visible' : 'hidden' }}
        onContextMenu={(e) => e.preventDefault()}
      >
        {render(entries, 0)}
      </PopoverSurface>
      {subItem && (
        <PopoverSurface
          ref={subRef}
          className={m.menu}
          role={panel ? 'dialog' : 'menu'}
          aria-label={panelItem?.label ?? subItem.label}
          tabIndex={-1}
          style={{
            width: panel ? undefined : (subItem.subWidth ?? 232),
            left: subPos?.left ?? -9999,
            top: subPos?.top ?? -9999,
            visibility: subPos ? 'visible' : 'hidden',
          }}
          onMouseEnter={() => {
            // Made it into the submenu: keep it, and keep its owner highlighted.
            window.clearTimeout(hoverTimer.current);
            setActive((a) => [rootItems.findIndex((i) => i.id === subItem.id), a[1]]);
          }}
          onContextMenu={(e) => e.preventDefault()}
        >
          {panel ?? render(subEntries, 1)}
        </PopoverSurface>
      )}
    </>,
    document.body,
  );
}
