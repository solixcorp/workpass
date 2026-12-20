'use client';

import { useState, type ComponentProps, type ReactNode } from 'react';
import { Icon, type IconName } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './Page.module.css';

export type PageProps = ComponentProps<'div'> & {
  /** 1200px for boards and dashboards instead of the 760px reading column. */
  wide?: boolean;
};

/** Page container: a centred 760px reading column, or `wide` (1200px) for boards and dashboards. */
export function Page({ wide = false, className, ...rest }: PageProps) {
  return <div className={cx(wide ? s.pageWide : s.page, className)} {...rest} />;
}

export type PageHeaderProps = Omit<ComponentProps<'header'>, 'title'> & {
  /** The page name, 28px (24px on phones), cut to one line. */
  title: ReactNode;
  /** One muted line under the title: what the page holds, or its meta (`작업 12개 · 3개 지남`). */
  description?: ReactNode;
  /** Buttons on the right of the title row; they wrap under it when the column is narrow. */
  actions?: ReactNode;
  /** Anything under the description (filters, a segmented control). */
  children?: ReactNode;
};

/**
 * Page header: a 28px title, one muted line under it, actions on the right of the title row.
 * No page icon: the sidebar already says where you are.
 */
export function PageHeader({ title, description, actions, children, className, ...rest }: PageHeaderProps) {
  return (
    <header className={cx(s.header, className)} {...rest}>
      <div className={s.titleRow}>
        <h1 className={s.title}>
          <span className={s.titleText}>{title}</span>
        </h1>
        {actions && <div className={s.actions}>{actions}</div>}
      </div>
      {description && <div className={s.subtitle}>{description}</div>}
      {children}
    </header>
  );
}

export type TaskGroupTone = 'danger' | 'accent' | 'muted';

export type TaskGroupProps = Omit<ComponentProps<'section'>, 'title'> & {
  /** The group's heading (`지난 작업`, `오늘`). Without it there is no header row. */
  title?: ReactNode;
  /** How many rows it holds, beside the title (hidden at 0). */
  count?: number;
  /** `danger` for overdue, `accent` for the group that matters now, `muted` for finished work. */
  tone?: TaskGroupTone;
  /** The title becomes a button that folds the rows away. */
  collapsible?: boolean;
  /** Folded at first (uncontrolled). */
  defaultCollapsed?: boolean;
  /** Folded (controlled): pass it with `onCollapsedChange`. */
  collapsed?: boolean;
  /** Called with the new state when the title is pressed, before it folds or unfolds. */
  onCollapsedChange?: (collapsed: boolean) => void;
  /** A short muted note after the count ("진행 중인 작업 포함", "30일 안"). */
  hint?: ReactNode;
  /** Extra content on the right of the header (a small button, a total). */
  aside?: ReactNode;
  /** Shown in place of the rows when `count` is 0. */
  empty?: ReactNode;
  /** The rows. */
  children?: ReactNode;
};

/** A titled group of task rows with a count, optionally folded away. */
export function TaskGroup({
  title,
  count = 0,
  tone,
  collapsible = false,
  defaultCollapsed = false,
  collapsed: collapsedProp,
  onCollapsedChange,
  hint,
  aside,
  empty,
  children,
  className,
  ...rest
}: TaskGroupProps) {
  const [own, setOwn] = useState(defaultCollapsed);
  const collapsed = collapsedProp ?? own;
  const toggle = () => {
    onCollapsedChange?.(!collapsed);
    setOwn(!collapsed);
  };
  return (
    <section className={cx(s.group, className)} data-tone={tone} {...rest}>
      {title && (
        <div className={s.groupHeader} data-tone={tone}>
          {collapsible ? (
            <button type="button" className={s.groupToggle} onClick={toggle} aria-expanded={!collapsed}>
              <span className={s.chevron} data-open={!collapsed}>
                <Icon name="chevronRight" size={14} strokeWidth={2} />
              </span>
              <span className={s.groupTitle}>{title}</span>
              {count > 0 && <span className={s.count}>{count}</span>}
            </button>
          ) : (
            <>
              <span className={s.groupTitle}>{title}</span>
              {count > 0 && <span className={s.count}>{count}</span>}
            </>
          )}
          {hint && <span className={s.groupHint}>{hint}</span>}
          {aside && <div className={s.groupAside}>{aside}</div>}
        </div>
      )}
      {!collapsed && (
        <div className={s.rows}>
          {children}
          {count === 0 && empty && <div className={s.groupEmpty}>{empty}</div>}
        </div>
      )}
    </section>
  );
}

export type EmptyStateProps = Omit<ComponentProps<'div'>, 'title'> & {
  /** A 22px muted icon above the title. */
  icon?: IconName;
  title: ReactNode;
  /** One or two plain sentences: why it is empty and what fills it. */
  body?: ReactNode;
  /** A button (새 작업) or two. */
  action?: ReactNode;
  children?: ReactNode;
};

/** Friendly, centred empty block. Use `action` for a button (e.g. 새 작업) and `children` for extras. */
export function EmptyState({ icon, title, body, action, children, className, ...rest }: EmptyStateProps) {
  return (
    <div className={cx(s.empty, className)} {...rest}>
      {icon && <Icon name={icon} size={22} className={s.emptyIcon} />}
      <div className={s.emptyTitle}>{title}</div>
      {body && <div className={s.emptyBody}>{body}</div>}
      {action && <div className={s.emptyAction}>{action}</div>}
      {children}
    </div>
  );
}
