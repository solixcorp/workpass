'use client';

import type { ComponentProps, CSSProperties } from 'react';
import { Badge, type BadgeTone } from '../../components/Badge/Badge';
import { Dot } from '../../components/Dot/Dot';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './ImpactView.module.css';

/** What happens to a task: the change itself, pushed later, runs into a fixed date, absorbed by slack, or waits undated. */
export type ImpactRowKind = 'root' | 'shifted' | 'conflict' | 'absorbed' | 'unscheduled';

/** The one-line verdict above the list. */
export interface ImpactHeadline {
  /** `ok`: nothing else moves · `warn`: tasks slip · `danger`: a fixed date is hit. */
  tone: 'ok' | 'warn' | 'danger';
  /** "작업 3개가 최대 2일 밀려요 · 고정 일정 1개와 충돌해요" */
  text: string;
}

/** A project whose last due date moves. */
export interface ImpactSlip {
  /** Project id (the React key). */
  id: string;
  name: string;
  /** Project hue (`--c-<color>`). */
  color: string;
  /** Finish date before and after, formatted ("11/28 (토)"). */
  from: string;
  to: string;
  /** By how much, formatted ("+3일"). */
  shift: string;
}

/** One task in the ripple tree, in display order (each task right under the task that pushed it). */
export interface ImpactRow {
  /** Task id, passed to `onSelectTask`. */
  id: string;
  /** Shown as "#14" before the title. */
  number?: number | null;
  title: string;
  kind: ImpactRowKind;
  /** Indent under the row that pushed it; 0 at the top. */
  depth: number;
  /** Badge text. Defaults by kind: 변경 · 밀림 · 충돌 · 흡수 · 미정 (the change itself may be 미룸 or 당김). */
  label?: string;
  /** By how much, formatted: "+2일", "3일 초과", "여유 1일 남음". */
  amount: string;
  /** Dates before, formatted ("11/24 (화)–26 (목)", "날짜 없음"). */
  from: string;
  /** Dates after. Given, the row reads from → to with the old dates struck through. */
  to?: string;
}

export type ImpactViewProps = Omit<ComponentProps<'div'>, 'children'> & {
  /** The verdict in a faint tone well. Leave it out for a bare list (a forecast card, a narrow panel). */
  headline?: ImpactHeadline;
  /** "밀림 2 · 충돌 1 · 흡수 0" under the headline. */
  counts?: { delayed: number; conflicts: number; absorbed: number };
  slips?: ImpactSlip[];
  rows: ImpactRow[];
  /** Opens a task. Without it the titles are plain text. */
  onSelectTask?: (id: string) => void;
};

const KIND_TONE: Record<ImpactRowKind, BadgeTone> = {
  root: 'outline',
  shifted: 'warn',
  conflict: 'danger',
  absorbed: 'ok',
  unscheduled: 'secondary',
};

const KIND_LABEL: Record<ImpactRowKind, string> = {
  root: '변경',
  shifted: '밀림',
  conflict: '충돌',
  absorbed: '흡수',
  unscheduled: '미정',
};

/**
 * What a delay does to everything after it: a verdict, the projects whose finish moves, and a tree of
 * the tasks it pushes (kind badge = what happens, amount = by how much).
 */
export function ImpactView({ headline, counts, slips, rows, onSelectTask, className, ...rest }: ImpactViewProps) {
  return (
    <div className={cx(s.wrap, className)} {...rest}>
      {headline && (
        <div className={s.summary} data-tone={headline.tone}>
          <Icon name={headline.tone === 'ok' ? 'checkCircle' : 'alert'} size={16} className={s.summaryIcon} />
          <div className={s.summaryBody}>
            <div className={s.summaryTitle}>{headline.text}</div>
            {counts && (
              <div className={s.stats}>
                <span className={s.stat}>
                  밀림 <b>{counts.delayed}</b>
                </span>
                <span className={s.stat}>
                  충돌 <b>{counts.conflicts}</b>
                </span>
                <span className={s.stat}>
                  흡수 <b>{counts.absorbed}</b>
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {slips && slips.length > 0 && (
        <ul className={s.slips}>
          {slips.map((p) => (
            <li key={p.id} className={s.slip}>
              <Dot project={p.color} aria-hidden="true" />
              <span className={s.slipName}>{p.name}</span>
              <span className={s.slipDates}>
                완료 {p.from} <Icon name="arrowRight" size={11} /> {p.to}
              </span>
              <span className={s.slipShift}>{p.shift}</span>
            </li>
          ))}
        </ul>
      )}

      {rows.length > 0 && (
        <ol className={s.tree}>
          {rows.map((row) => (
            <li
              key={row.id}
              className={s.item}
              data-kind={row.kind}
              data-nested={row.depth > 0 || undefined}
              style={{ '--depth': row.depth } as CSSProperties}
            >
              <span className={s.node} aria-hidden="true" />
              <div className={s.body}>
                <button
                  type="button"
                  className={s.title}
                  onClick={() => onSelectTask?.(row.id)}
                  disabled={!onSelectTask}
                  title={row.title}
                >
                  {row.number ? <span className={s.num}>#{row.number}</span> : null}
                  {row.title}
                </button>
                <span className={s.dates}>
                  {row.to != null ? (
                    <>
                      <span className={s.from}>{row.from}</span>
                      <Icon name="arrowRight" size={11} />
                      <span>{row.to}</span>
                    </>
                  ) : (
                    <span>{row.from}</span>
                  )}
                </span>
              </div>
              <span className={s.tags}>
                <Badge tone={KIND_TONE[row.kind]}>{row.label ?? KIND_LABEL[row.kind]}</Badge>
                <span className={s.amount} data-kind={row.kind}>
                  {row.amount}
                </span>
              </span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
