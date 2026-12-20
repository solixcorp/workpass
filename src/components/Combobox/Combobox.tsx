'use client';

import {
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
} from 'react';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import { inputClass } from '../Input/Input';
import { MenuHint, MenuItem } from '../Menu/Menu';
import { Popover } from '../Popover/Popover';
import s from './Combobox.module.css';

export interface ComboboxOption {
  value: string;
  /** What the list and the button show, and what the search matches. */
  label: string;
  /** Before the label: a <Dot>, an <Avatar size="xs">. */
  icon?: ReactNode;
  /** Muted text on the right (an email, a count). */
  hint?: ReactNode;
  /** More words the search matches, not shown (an email, an English name). */
  keywords?: string;
  disabled?: boolean;
}

type Common = {
  options: ComboboxOption[];
  /** What is being picked (`프로젝트`, `담당자`). Names the button when there is no `aria-labelledby`, and the list and its search field. */
  label: string;
  /** On the button when nothing is picked. */
  placeholder?: string;
  /** In the search field. */
  searchPlaceholder?: string;
  /** In place of the list when the search matches nothing. */
  emptyText?: ReactNode;
  /**
   * Offer to make what was typed when it matches no option exactly (`“채용” 만들기`). The app makes it
   * and picks it.
   */
  onCreate?: (query: string) => void;
  /** The create row's text. */
  createLabel?: (query: string) => ReactNode;
  /** Whether an option matches the search. By default: the label or keywords contain it, or their 초성 do, spaces aside (`ㅈㅍㄹ` finds 제품 런칭). */
  filter?: (option: ComboboxOption, query: string) => boolean;
  /** Name for a plain <form>: one hidden input per picked value. */
  name?: string;
  /** Id of the button, for a <Label htmlFor>. */
  id?: string;
  'aria-labelledby'?: string;
  'aria-describedby'?: string;
  disabled?: boolean;
  /** Red border (sets aria-invalid). */
  invalid?: boolean;
  /** Line the list up with the button's left (`start`) or right (`end`) edge. */
  align?: 'start' | 'end';
  /** Width of the list in px. By default as wide as the button, at least 240. */
  width?: number;
  /** On the default button. */
  className?: string;
  /**
   * Your own button in place of the boxed field (a ghost Button with the project's dot, an
   * AvatarStack in a button). One element that takes a ref; it gets the combobox role and states.
   */
  children?: ReactElement;
};

export type ComboboxProps = Common &
  (
    | {
        multiple?: false;
        value: string | null;
        onChange: (value: string) => void;
      }
    | {
        /** Pick any number: the list stays open, and Enter or a click toggles. */
        multiple: true;
        value: string[];
        onChange: (value: string[]) => void;
      }
  );

const CHOSEONG = 'ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ';

/** Each Hangul syllable as its first consonant (제품 → ㅈㅍ); other characters stay. */
function initials(text: string): string {
  let out = '';
  for (const ch of text) {
    const i = ch.charCodeAt(0) - 0xac00;
    out += i >= 0 && i < 11172 ? CHOSEONG[Math.floor(i / 588)] : ch;
  }
  return out;
}

function contains(text: string, query: string): boolean {
  const t = text.toLowerCase();
  const q = query.toLowerCase();
  if (t.includes(q)) return true;
  // A lone consonant in the query (ㅈㅍ, 제ㅍ) searches by 초성, across spaces (ㄱㅇ finds 고객 인터뷰).
  const bare = (x: string) => initials(x).replace(/\s+/g, '');
  return /[ㄱ-ㅎ]/.test(q) && bare(t).includes(bare(q));
}

const defaultFilter = (o: ComboboxOption, q: string) => contains(o.label, q) || (!!o.keywords && contains(o.keywords, q));

type Row = { kind: 'option'; option: ComboboxOption } | { kind: 'create'; query: string };

const pickable = (r: Row | undefined) => !!r && (r.kind === 'create' || !r.option.disabled);

/** The next pickable row after `from` going `dir`, wrapping; -1 when there is none. */
function step(rows: Row[], from: number, dir: 1 | -1): number {
  const n = rows.length;
  const start = from < 0 ? (dir === 1 ? -1 : n) : from;
  for (let k = 1; k <= n; k++) {
    const i = (((start + dir * k) % n) + n) % n;
    if (pickable(rows[i])) return i;
  }
  return -1;
}

/**
 * A field that picks from a long list by typing: projects, people, time zones. Pressing the button
 * opens a list with a search field on top; ↑↓ move, Enter picks, Esc or Tab closes and gives focus
 * back to the button. `multiple` picks several (담당자) and keeps the list open. Use a Select for a
 * handful of fixed choices, and RadioGroup when every choice needs to be seen.
 */
export function Combobox(props: ComboboxProps) {
  const {
    options,
    label,
    placeholder = '선택',
    searchPlaceholder = '검색',
    emptyText = '맞는 항목이 없어요',
    onCreate,
    createLabel = (q) => `“${q}” 만들기`,
    filter = defaultFilter,
    name,
    id,
    disabled = false,
    invalid = false,
    align = 'start',
    width,
    className,
    children,
  } = props;
  const anchor = useRef<HTMLElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const base = useId();
  const dialogId = `${base}-dialog`;
  const listId = `${base}-list`;
  const rowId = (i: number) => `${base}-row-${i}`;

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(-1);
  const [fit, setFit] = useState(240);

  const picked = props.multiple ? props.value : props.value === null ? [] : [props.value];
  const isPicked = (v: string) => picked.includes(v);

  const rowsFor = (text: string): Row[] => {
    const q = text.trim();
    const found: Row[] = (q ? options.filter((o) => filter(o, q)) : options).map((option) => ({ kind: 'option', option }));
    const exact = options.some((o) => o.label.toLowerCase() === q.toLowerCase());
    return onCreate && q && !exact ? [...found, { kind: 'create', query: q }] : found;
  };
  const rows = rowsFor(query);

  const show = () => {
    if (disabled) return;
    const all = rowsFor('');
    const at = all.findIndex((r) => r.kind === 'option' && isPicked(r.option.value) && !r.option.disabled);
    setQuery('');
    setActive(at >= 0 ? at : step(all, -1, 1));
    setFit(Math.max(240, anchor.current?.offsetWidth ?? 0));
    setOpen(true);
  };

  const hide = () => {
    setOpen(false);
    anchor.current?.focus({ preventScroll: true });
  };

  const pick = (row: Row) => {
    if (row.kind === 'create') {
      onCreate?.(row.query);
      if (props.multiple) {
        setQuery('');
        setActive(step(rowsFor(''), -1, 1));
      } else hide();
      return;
    }
    const v = row.option.value;
    if (props.multiple) {
      props.onChange(isPicked(v) ? props.value.filter((x) => x !== v) : [...props.value, v]);
      return;
    }
    if (v !== props.value) props.onChange(v);
    hide();
  };

  // Keep the highlighted row in view while the keys move it.
  useEffect(() => {
    if (open && active >= 0) list.current?.querySelector(`[data-row="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [open, active]);

  const onSearchKey = (e: KeyboardEvent<HTMLInputElement>) => {
    // Keys while a Hangul syllable is still being composed belong to the IME.
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    switch (e.key) {
      case 'ArrowDown':
      case 'ArrowUp':
        e.preventDefault();
        setActive((a) => step(rows, a, e.key === 'ArrowDown' ? 1 : -1));
        return;
      case 'Enter':
        e.preventDefault();
        if (pickable(rows[active])) pick(rows[active]!);
        return;
      case 'Tab':
        e.preventDefault();
        hide();
        return;
    }
  };

  const shown = options.filter((o) => isPicked(o.value));
  const single = !props.multiple ? shown[0] : undefined;
  const valueText = shown.map((o) => o.label).join(', ');

  const trigger = {
    id,
    role: 'combobox',
    'aria-haspopup': 'dialog' as const,
    'aria-expanded': open,
    'aria-controls': open ? dialogId : undefined,
    'aria-label': props['aria-labelledby'] ? undefined : label,
    'aria-labelledby': props['aria-labelledby'],
    'aria-describedby': props['aria-describedby'],
    'aria-invalid': invalid || undefined,
    'data-active': open ? 'true' : undefined,
    onClick: (e: MouseEvent<HTMLElement>) => {
      if (e.defaultPrevented) return;
      if (open) hide();
      else show();
    },
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (e.defaultPrevented || open || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
      e.preventDefault();
      e.stopPropagation();
      show();
    },
  };

  return (
    <>
      {children ? (
        <Slot ref={anchor} {...trigger}>
          {children}
        </Slot>
      ) : (
        <button
          ref={(n) => {
            anchor.current = n;
          }}
          type="button"
          className={inputClass(cx(s.trigger, className))}
          disabled={disabled}
          {...trigger}
        >
          {single?.icon && <span className={s.icon}>{single.icon}</span>}
          <span className={cx(s.value, !valueText && s.placeholder)}>{valueText || placeholder}</span>
          <Icon name="chevronsUpDown" size={15} className={s.chevron} />
        </button>
      )}
      {name && picked.map((v) => <input key={v} type="hidden" name={name} value={v} />)}
      <Popover anchor={anchor} open={open} onClose={hide} align={align} width={width ?? fit} id={dialogId} aria-label={label} initialFocus={input}>
        <div className={s.search}>
          <Icon name="search" size={15} />
          <input
            ref={input}
            className={s.input}
            role="combobox"
            aria-label={`${label} 검색`}
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={active >= 0 && rows[active] ? rowId(active) : undefined}
            placeholder={searchPlaceholder}
            value={query}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(step(rowsFor(e.target.value), -1, 1));
            }}
            onKeyDown={onSearchKey}
          />
        </div>
        <div ref={list} id={listId} role="listbox" aria-label={label} aria-multiselectable={props.multiple || undefined} className={s.list}>
          {rows.map((row, i) => {
            const common = {
              id: rowId(i),
              role: 'option',
              'data-row': i,
              className: s.option,
              // The search field keeps focus; the row only reports the press.
              onMouseDown: (e: MouseEvent) => e.preventDefault(),
              onMouseMove: () => {
                if (active !== i && pickable(row)) setActive(i);
              },
              onClick: () => {
                if (pickable(row)) pick(row);
              },
            };
            if (row.kind === 'create') {
              return (
                <MenuItem key="create" asChild active={active === i}>
                  <div {...common} aria-selected={false}>
                    <Icon name="plus" />
                    <span className={s.label}>{createLabel(row.query)}</span>
                  </div>
                </MenuItem>
              );
            }
            const o = row.option;
            const on = isPicked(o.value);
            return (
              <MenuItem key={`option:${o.value}`} asChild active={active === i} selected={on}>
                <div {...common} aria-selected={on} aria-disabled={o.disabled || undefined}>
                  {o.icon}
                  <span className={s.label}>{o.label}</span>
                  {o.hint && <MenuHint>{o.hint}</MenuHint>}
                  <span className={s.check} data-on={on || undefined}>
                    <Icon name="check" size={15} />
                  </span>
                </div>
              </MenuItem>
            );
          })}
        </div>
        {rows.length === 0 && (
          <div className={s.empty} role="status">
            {emptyText}
          </div>
        )}
      </Popover>
    </>
  );
}
