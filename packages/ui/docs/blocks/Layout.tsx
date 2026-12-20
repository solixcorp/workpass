import type { CSSProperties, ReactNode } from 'react';
import { Icon, cx } from '../../src';
import s from './docs.module.css';
import { useThemeSync } from './theme';

/** Put once on every docs page: makes the page follow the toolbar's light/dark switch. */
export function ThemeSync() {
  useThemeSync();
  return null;
}

/** Root of every block: opts out of Storybook's markdown styles (`sb-unstyled`) and sets the base type. */
export function Block({ children, className, style }: { children: ReactNode; className?: string; style?: CSSProperties }) {
  return (
    <div className={cx('sb-unstyled', s.root, className)} style={style}>
      {children}
    </div>
  );
}

/**
 * A small table built from divs (Storybook's markdown tables have fixed light colours).
 * `columns` sets the grid, e.g. "160px 1fr 1fr".
 */
export function DocTable({ head, rows, columns }: { head: ReactNode[]; rows: ReactNode[][]; columns?: string }) {
  const grid = { gridTemplateColumns: columns ?? `repeat(${head.length}, minmax(0, 1fr))` };
  return (
    <Block>
      <div className={s.table} role="table">
        <div className={s.tr} role="row" style={grid}>
          {head.map((h, i) => (
            <div key={i} className={s.th} role="columnheader">
              {h}
            </div>
          ))}
        </div>
        {rows.map((r, i) => (
          <div key={i} className={s.tr} role="row" style={grid}>
            {r.map((c, j) => (
              <div key={j} className={s.td} role="cell">
                {c}
              </div>
            ))}
          </div>
        ))}
      </div>
    </Block>
  );
}

/** Two panels side by side: what to do, and what not to do. */
export function DoDont({ children }: { children: ReactNode }) {
  return (
    <Block>
      <div className={s.doDont}>{children}</div>
    </Block>
  );
}

function Panel({ kind, caption, children, stageStyle }: { kind: 'do' | 'dont'; caption: ReactNode; children: ReactNode; stageStyle?: CSSProperties }) {
  return (
    <figure className={s.panel} style={{ margin: 0 }}>
      <div className={s.stage} style={stageStyle}>
        {children}
      </div>
      <figcaption className={s.caption}>
        <span className={s.verdict} data-kind={kind}>
          <Icon name={kind === 'do' ? 'check' : 'x'} size={14} />
          {kind === 'do' ? '이렇게' : '이렇게 하지 않아요'}
        </span>
        <span>{caption}</span>
      </figcaption>
    </figure>
  );
}

export function Do({ caption, children, stageStyle }: { caption: ReactNode; children: ReactNode; stageStyle?: CSSProperties }) {
  return (
    <Panel kind="do" caption={caption} stageStyle={stageStyle}>
      {children}
    </Panel>
  );
}

export function Dont({ caption, children, stageStyle }: { caption: ReactNode; children: ReactNode; stageStyle?: CSSProperties }) {
  return (
    <Panel kind="dont" caption={caption} stageStyle={stageStyle}>
      {children}
    </Panel>
  );
}
