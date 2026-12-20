'use client';

import {
  createContext,
  useCallback,
  useContext,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type KeyboardEvent,
} from 'react';
import { cx } from '../../lib/cx';
import { Segment, SegmentedControl, type SegmentedControlProps } from '../Segmented/Segmented';
import s from './Tabs.module.css';

type Part = 'tab' | 'panel';

interface TabsState {
  value: string;
  select: (value: string) => void;
  activation: 'auto' | 'manual';
  idOf: (part: Part, value: string) => string;
  hasPanel: (value: string) => boolean;
  addPanel: (value: string) => () => void;
  /** Another tab has been chosen since the first render: panels fade in from then on. */
  moved: boolean;
}

const TabsContext = createContext<TabsState | null>(null);
/** The tab that Tab lands on: the chosen one, or the first enabled one when none is chosen. */
const StopContext = createContext<string | null>(null);

function useTabs(who: string): TabsState {
  const ctx = useContext(TabsContext);
  if (!ctx) throw new Error(`<${who}> must be inside <Tabs>`);
  return ctx;
}

export type TabsProps = Omit<ComponentProps<'div'>, 'defaultValue' | 'onChange'> & {
  /** The chosen tab (controlled): pass it with `onValueChange`. */
  value?: string;
  /** The tab chosen at first (uncontrolled). */
  defaultValue?: string;
  /** Called with the tab's `value` when another tab is chosen. */
  onValueChange?: (value: string) => void;
  /**
   * `auto` (default): ← → choose the tab they land on, for panels that show at once.
   * `manual`: ← → only move focus and Enter or Space chooses, for panels that take a while to load.
   */
  activation?: 'auto' | 'manual';
};

/**
 * Tabs: a <TabList> of <Tab>s and one <TabPanel> per tab. Wires up the roles, ids and keys
 * (← → Home End move between tabs, Tab goes into the panel). Looks like a SegmentedControl.
 */
export function Tabs({ value: valueProp, defaultValue = '', onValueChange, activation = 'auto', ...rest }: TabsProps) {
  const [own, setOwn] = useState(defaultValue);
  const value = valueProp ?? own;
  const base = useId();
  // The first panel is simply there; only a panel the user switched to fades in.
  const first = useRef(value);
  const moved = useRef(false);
  if (value !== first.current) moved.current = true;
  const [panels, setPanels] = useState<ReadonlySet<string>>(() => new Set());

  const select = useCallback(
    (next: string) => {
      if (next === value) return;
      setOwn(next);
      onValueChange?.(next);
    },
    [value, onValueChange],
  );

  const addPanel = useCallback((v: string) => {
    setPanels((p) => (p.has(v) ? p : new Set(p).add(v)));
    return () =>
      setPanels((p) => {
        if (!p.has(v)) return p;
        const n = new Set(p);
        n.delete(v);
        return n;
      });
  }, []);

  const ctx = useMemo<TabsState>(
    () => ({
      value,
      select,
      activation,
      // Ids are whitespace-separated in aria-controls, so the value is escaped.
      idOf: (part, v) => `${base}-${part}-${encodeURIComponent(v)}`,
      hasPanel: (v) => panels.has(v),
      addPanel,
      moved: moved.current,
    }),
    // moved.current only flips together with value
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [value, select, activation, base, panels, addPanel],
  );

  return (
    <TabsContext.Provider value={ctx}>
      <div {...rest} />
    </TabsContext.Provider>
  );
}

export type TabListProps = Omit<SegmentedControlProps, 'role'>;

const enabledTabs = (list: HTMLElement | null) =>
  [...(list?.querySelectorAll<HTMLButtonElement>('[role="tab"]') ?? [])].filter((t) => !t.disabled);

/** The row of tabs. Give it an `aria-label` (`작업 상태`). `size` and `full` as in SegmentedControl. */
export function TabList({ onKeyDown, ref, ...rest }: TabListProps) {
  const ctx = useTabs('TabList');
  const own = useRef<HTMLDivElement>(null);
  const [stop, setStop] = useState<string | null>(null);

  // Read the tabs after every render: the chosen one may be missing or disabled, and the row
  // must still be reachable with Tab.
  useLayoutEffect(() => {
    const tabs = enabledTabs(own.current);
    const want = (tabs.find((t) => t.dataset.tabValue === ctx.value) ?? tabs[0])?.dataset.tabValue ?? null;
    setStop((s) => (s === want ? s : want));
  });

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    onKeyDown?.(e);
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const tabs = enabledTabs(own.current);
    const i = tabs.indexOf(e.target as HTMLButtonElement);
    if (i < 0) return;
    const n = tabs.length;
    let next: number;
    switch (e.key) {
      case 'ArrowRight':
        next = (i + 1) % n;
        break;
      case 'ArrowLeft':
        next = (i - 1 + n) % n;
        break;
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = n - 1;
        break;
      default:
        return;
    }
    e.preventDefault();
    const tab = tabs[next]!;
    tab.focus();
    if (ctx.activation === 'auto' && tab.dataset.tabValue !== undefined) ctx.select(tab.dataset.tabValue);
  };

  return (
    <StopContext.Provider value={stop}>
      <SegmentedControl
        ref={(node) => {
          own.current = node;
          if (typeof ref === 'function') return ref(node);
          if (ref) ref.current = node;
        }}
        role="tablist"
        aria-orientation="horizontal"
        onKeyDown={onKey}
        {...rest}
      />
    </StopContext.Provider>
  );
}

export type TabProps = Omit<ComponentProps<'button'>, 'value'> & {
  /** Which panel it shows: the same `value` as its <TabPanel>. */
  value: string;
};

/** One tab. A count goes in its label (`완료 18`); a disabled tab says why elsewhere. */
export function Tab({ value, onClick, ...rest }: TabProps) {
  const ctx = useTabs('Tab');
  const stop = useContext(StopContext);
  const selected = ctx.value === value;
  return (
    <Segment
      role="tab"
      id={ctx.idOf('tab', value)}
      aria-selected={selected}
      aria-controls={ctx.hasPanel(value) ? ctx.idOf('panel', value) : undefined}
      tabIndex={(stop ?? (selected ? value : null)) === value ? 0 : -1}
      active={selected}
      data-tab-value={value}
      onClick={(e) => {
        onClick?.(e);
        if (!e.defaultPrevented) ctx.select(value);
      }}
      {...rest}
    />
  );
}

export type TabPanelProps = ComponentProps<'div'> & {
  /** The `value` of the tab that shows it. */
  value: string;
  /**
   * Keep the content mounted while another tab is chosen (hidden), so what was typed or scrolled
   * stays. Off by default: a hidden panel renders nothing inside.
   */
  keepMounted?: boolean;
};

/** What a tab shows. Only the chosen tab's panel is visible; it takes focus with Tab after the row. */
export function TabPanel({ value, keepMounted = false, className, children, ...rest }: TabPanelProps) {
  const { value: chosen, idOf, addPanel, moved } = useTabs('TabPanel');
  const selected = chosen === value;
  useLayoutEffect(() => addPanel(value), [addPanel, value]);
  return (
    <div
      role="tabpanel"
      id={idOf('panel', value)}
      aria-labelledby={idOf('tab', value)}
      tabIndex={0}
      hidden={!selected}
      data-enter={selected && moved ? 'true' : undefined}
      className={cx(s.panel, className)}
      {...rest}
    >
      {selected || keepMounted ? children : null}
    </div>
  );
}
