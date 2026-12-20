'use client';

import type { ComponentProps, ReactNode } from 'react';
import { Avatar, AvatarStack } from '../../components/Avatar/Avatar';
import { Checkbox, type CheckboxPriority, type CheckboxStatus } from '../../components/Checkbox/Checkbox';
import { IconButton } from '../../components/Button/Button';
import { tip } from '../../components/Tooltip/Tooltip';
import { Icon, type IconName } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './TaskRow.module.css';

/**
 * How long the completion plays (the strike draws in, then the ink fades to grey). Keep the row in
 * place with `completing` for this long before moving it to its done list.
 */
export const TASK_ROW_COMPLETE_MS = 600;

/**
 * How the date reads: `overdue` red, `today` bold ink, `soon` (within two days) a little darker,
 * `imminent` (a timed due within the hour, "23분 남음") orange; `default` and `done` stay muted.
 */
export type TaskRowDateTone = 'overdue' | 'today' | 'soon' | 'imminent' | 'default' | 'done';

export interface TaskRowDate {
  /** What the row shows: "내일 오후 3:00", "11/18 (화) – 11/20 (목)", "3일 지남", "40분 남음". */
  label: string;
  tone?: TaskRowDateTone;
  /** The plain date for the tooltip when `label` is relative ("3일 지남" → "11월 20일 (금)"). */
  full?: string | null;
}

export interface TaskRowPerson {
  id: string;
  name: string;
  src?: string | null;
}

export interface TaskRowEstimate {
  /** "1시간", or "40분 / 1시간" once time has been tracked. */
  label: string;
  /** Tooltip: "예상 1시간 · 지금까지 40분". Defaults to "예상 시간". */
  tip?: string | null;
}

export type TaskRowProps = Omit<ComponentProps<'div'>, 'title' | 'children'> & {
  /** The task id: written to `data-task-row`, which the list's keyboard and pointer selection read. */
  id: string;
  title: ReactNode;
  status: CheckboxStatus;
  priority?: CheckboxPriority;

  /** Completion in flight: the box fills, the tick draws in, the title strikes through and fades. */
  completing?: boolean;
  /** Open in the task panel. */
  selected?: boolean;
  /** Picked for a bulk action (⌘/Shift+click): filled, and `aria-selected`. */
  picked?: boolean;
  /** Right-clicked on its own: ringed while its context menu is open (`data-context`). */
  context?: boolean;
  /** Can't be changed: the checkbox is shown but can't be ticked. */
  readOnly?: boolean;
  /** Marks the row as the one that can edit its title in place (`data-renamable`). */
  renamable?: boolean;
  /**
   * Shown instead of the title while it is edited in place (use <TaskRowTitleInput>). The row is
   * ringed and marked `data-renaming` while this is set.
   */
  titleEditor?: ReactNode;

  /** A note icon after the title. */
  hasNotes?: boolean;
  date?: TaskRowDate | null;
  /** A fixed appointment: a pin on the date, or "고정" when there is no date to show. */
  fixed?: boolean;
  /** Unfinished tasks this one waits for ("대기 2"). Hidden at 0. */
  waitingOn?: number;
  /** Unfinished tasks waiting for this one ("후속 3"). Hidden at 0. */
  blocking?: number;
  /** A timer is recording this task: time so far, and of the estimate ("25분 / 1시간"). */
  timer?: string | null;
  /** Expected time, when no timer runs. */
  estimate?: TaskRowEstimate | null;
  /** Times it was put off ("3회 미룸", orange). Hidden at 0. */
  postponed?: number;
  /** Project name and hue (`--c-<color>`). */
  project?: { name: string; color: string } | null;
  /** Assignees: one by name ("민겸"), more as "민겸 외 2명" with a stack of discs. */
  assignees?: TaskRowPerson[];

  /**
   * Meta items of your own (use <TaskRowMetaItem>). `metaStart` goes right after the date, `metaEnd`
   * after everything else; on wide rows the date and project still sit at the end, by CSS order.
   */
  metaStart?: ReactNode;
  metaEnd?: ReactNode;

  /** Shown instead of the checkbox, e.g. a status mark on a row that can't be ticked (휴지통). */
  leading?: ReactNode;

  /** Extra hover actions, before the open button (e.g. a postpone button and its popover). */
  actions?: ReactNode;
  /** Keep the hover actions shown, e.g. while a menu opened from them is up. */
  actionsOpen?: boolean;
  /** Extra class for the actions cell. */
  actionsClassName?: string;

  /** The checkbox was pressed. The press does not reach the row. */
  onToggle?: () => void;
  /** The open button was pressed. The press does not reach the row. Without it there is no open button. */
  onOpen?: () => void;
  /** The open button's name and tooltip (default 열기), e.g. "디자인 스튜디오에서 열기". */
  openLabel?: string;
  /** The open button's icon (default chevronRight), e.g. arrowUpRight when it leaves this space. */
  openIcon?: IconName;
};

/**
 * One task in a list: [checkbox] [title + meta] [hover actions]. Meta is muted text with small
 * icons; only an overdue date (red), today (bold), due within the hour and "N회 미룸" (orange)
 * carry emphasis. Wide rows keep the meta on the title line, right-aligned with the date last so
 * dates line up down the list; narrow rows stack it under the title.
 *
 * Presentational: pass row-level handlers (`onClick`, `onKeyDown`, `onMouseDown`, `ref` …) as you
 * would to a <div>; they land on the row, which is focusable.
 */
export function TaskRow({
  id,
  title,
  status,
  priority = 0,
  completing = false,
  selected = false,
  picked = false,
  context = false,
  readOnly = false,
  renamable = false,
  titleEditor,
  hasNotes = false,
  date,
  fixed = false,
  waitingOn = 0,
  blocking = 0,
  timer,
  estimate,
  postponed = 0,
  project,
  assignees = [],
  metaStart,
  metaEnd,
  leading,
  actions,
  actionsOpen = false,
  actionsClassName,
  onToggle,
  onOpen,
  openLabel = '열기',
  openIcon = 'chevronRight',
  className,
  ...rest
}: TaskRowProps) {
  const done = status === 'done' || completing;
  const renaming = titleEditor != null && titleEditor !== false;
  // One person by name; more as "민겸 외 2명" (everyone in the tooltip).
  const assignee = assignees.length ? (assignees.length === 1 ? assignees[0]!.name : `${assignees[0]!.name} 외 ${assignees.length - 1}명`) : null;
  const hasMeta = !!(date || fixed || waitingOn > 0 || blocking > 0 || timer || estimate || postponed > 0 || project || assignee || metaStart || metaEnd);

  return (
    <div
      className={cx(s.row, done && s.done, completing && s.completing, selected && s.selected, picked && s.picked, status === 'canceled' && s.canceled, className)}
      data-task-row={id}
      data-renamable={renamable ? '' : undefined}
      data-context={context || undefined}
      data-renaming={renaming || undefined}
      aria-selected={picked || undefined}
      tabIndex={0}
      {...rest}
    >
      {leading ?? (
        <Checkbox
          className={s.check}
          status={done ? 'done' : status}
          priority={priority}
          onToggle={onToggle}
          animate={completing}
          disabled={readOnly}
        />
      )}

      <div className={s.main}>
        <div className={s.content}>
          <div className={s.titleLine}>
            {renaming ? (
              titleEditor
            ) : (
              <span className={s.title}>
                <span className={s.titleText}>{title}</span>
              </span>
            )}
            {hasNotes && (
              <span className={s.noteIcon} {...tip('메모 있음', { side: 'top' })}>
                <Icon name="list" size={13} />
              </span>
            )}
          </div>
          {hasMeta && (
            <div className={s.meta}>
              {date && (
                <span
                  className={cx(s.item, s.date)}
                  data-tone={date.tone ?? 'default'}
                  {...tip(fixed ? '고정 일정: 날짜가 움직이지 않아요' : date.full, { side: 'top' })}
                >
                  {fixed && <Icon name="pin" size={13} />}
                  {date.label}
                </span>
              )}
              {!date && fixed && (
                <span className={s.item} {...tip('날짜가 움직이지 않는 고정 일정', { side: 'top' })}>
                  <Icon name="pin" size={13} /> 고정
                </span>
              )}
              {metaStart}
              {waitingOn > 0 && (
                <span className={s.item} {...tip(`먼저 끝나야 하는 작업 ${waitingOn}개`, { side: 'top' })}>
                  <Icon name="lock" size={13} /> 대기 {waitingOn}
                </span>
              )}
              {blocking > 0 && (
                <span className={s.item} {...tip(`이 작업을 기다리는 작업 ${blocking}개`, { side: 'top' })}>
                  <Icon name="link" size={13} /> 후속 {blocking}
                </span>
              )}
              {timer ? (
                <span className={s.item} data-tone="running" {...tip('기록 중', { side: 'top' })}>
                  <span className={s.liveDot} aria-hidden="true" />
                  {timer}
                </span>
              ) : (
                estimate && (
                  <span className={s.item} {...tip(estimate.tip || '예상 시간', { side: 'top' })}>
                    <Icon name="timer" size={13} />
                    {estimate.label}
                  </span>
                )
              )}
              {postponed > 0 && (
                <span className={s.item} data-tone="warn" {...tip(`${postponed}번 미뤘어요`, { side: 'top' })}>
                  <Icon name="postpone" size={13} /> {postponed}회 미룸
                </span>
              )}
              {project && (
                <span className={cx(s.item, s.project)}>
                  <span className={s.swatch} style={{ background: `var(--c-${project.color})` }} aria-hidden="true" />
                  <span className={s.projectName}>{project.name}</span>
                </span>
              )}
              {assignee && (
                <span className={s.assignee} {...tip(`담당 ${assignees.map((p) => p.name).join(', ')}`, { side: 'top' })}>
                  {assignees.length === 1 ? (
                    <Avatar name={assignee} src={assignees[0]!.src} size="sm" className={s.assigneeAvatar} />
                  ) : (
                    <AvatarStack people={assignees} size="xs" />
                  )}
                  <span className={s.assigneeName}>{assignee}</span>
                </span>
              )}
              {metaEnd}
            </div>
          )}
        </div>
      </div>

      <div className={cx(s.actions, actionsClassName)} data-open={actionsOpen}>
        {actions}
        {onOpen && (
          <IconButton
            className={s.openBtn}
            aria-label={openLabel}
            tabIndex={-1}
            {...tip(openLabel, { side: 'top', kbd: '↵' })}
            onClick={(e) => {
              e.stopPropagation();
              onOpen();
            }}
          >
            <Icon name={openIcon} size={15} />
          </IconButton>
        )}
      </div>
    </div>
  );
}

export type TaskRowMetaItemProps = ComponentProps<'span'> & {
  /** `warn` orange (e.g. "2일 후 영구 삭제"), `running` blue with tabular figures. */
  tone?: 'warn' | 'running';
};

/** One item in a row's meta line, for `metaStart` / `metaEnd`: muted 13px text, 13px icons. */
export function TaskRowMetaItem({ tone, className, ...rest }: TaskRowMetaItemProps) {
  return <span className={cx(s.item, className)} data-tone={tone} {...rest} />;
}

/**
 * The title as a field, for <TaskRow titleEditor>: same type and line height as the title, no box
 * (the row is ringed instead). Clicks inside only move the caret; they don't reach the row.
 */
export function TaskRowTitleInput({ className, onClick, onMouseDown, ...rest }: ComponentProps<'input'>) {
  return (
    <input
      className={cx(s.title, s.renameInput, className)}
      onClick={(e) => {
        e.stopPropagation();
        onClick?.(e);
      }}
      onMouseDown={(e) => {
        e.stopPropagation();
        onMouseDown?.(e);
      }}
      {...rest}
    />
  );
}
