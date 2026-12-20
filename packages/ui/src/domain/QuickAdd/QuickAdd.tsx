'use client';

import { forwardRef, useImperativeHandle, useRef, type ComponentProps, type FocusEvent, type KeyboardEvent, type MouseEvent } from 'react';
import { Badge, type BadgeTone } from '../../components/Badge/Badge';
import { IconButton } from '../../components/Button/Button';
import { Dot } from '../../components/Dot/Dot';
import { Kbd } from '../../components/Kbd/Kbd';
import { Spinner } from '../../components/Spinner/Spinner';
import { tip } from '../../components/Tooltip/Tooltip';
import { Icon, type IconName } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './QuickAdd.module.css';

/* The quick-add composer, split into parts the app assembles:

     <QuickAddComposer variant active>      wrap: spacing, modal look, "in use" state
       <QuickAddField …/>                   + / spinner · input · send ↑ or "?" help
       <QuickAddChips …/>                   what the line was read as (+ default date, odds)
       <QuickAddJevRow …/>                  Jev's suggestions for what the line left open
       <QuickAddSyntaxHelp …/>              the cheat-sheet
     </QuickAddComposer>

   Parsing, the store, Jev and the odds request live in the app; these only draw what they are given. */

/** Keep focus in the text field when a chip or button inside the composer is clicked. */
const keepFocus = (e: MouseEvent) => e.preventDefault();

// ───────────────────────────── composer

export type QuickAddVariant = 'inline' | 'modal';

export type QuickAddComposerProps = ComponentProps<'div'> & {
  /** `inline` sits on top of a list (24px below); `modal` is the bigger field in the 새 작업 dialog. */
  variant?: QuickAddVariant;
  /** The field is focused or has text: darkens the + and shows the help button's label. */
  active?: boolean;
};

/** The frame around the field, its chip rows and the help panel. */
export function QuickAddComposer({ variant = 'inline', active, className, ...rest }: QuickAddComposerProps) {
  return <div className={cx(s.wrap, variant === 'modal' && s.modal, active && s.active, className)} {...rest} />;
}

// ───────────────────────────── field

export interface QuickAddFieldProps {
  value: string;
  onChange: (value: string) => void;
  /** Enter (not while a Hangul syllable is being composed) or the ↑ button. */
  onSubmit: () => void;
  placeholder?: string;
  autoFocus?: boolean;
  /** Adding right now: a spinner replaces the + and the send button is disabled. */
  busy?: boolean;
  /** The line has a title. When false the send button is disabled and says a title is missing. */
  canSubmit?: boolean;
  /** Toggles the syntax help. Leave it out to hide the "?" button (the modal always shows the help). */
  onHelpToggle?: () => void;
  helpOpen?: boolean;
  /** Runs before the built-in keys (Enter submits, Escape clears then blurs); `preventDefault()` skips them. */
  onKeyDown?: (e: KeyboardEvent<HTMLInputElement>) => void;
  onFocus?: (e: FocusEvent<HTMLInputElement>) => void;
  onBlur?: (e: FocusEvent<HTMLInputElement>) => void;
  className?: string;
}

/**
 * The rounded composer field: a leading + (a spinner while adding), the text input, and on the right
 * a round ↑ send button once something is typed, or the "?" help toggle while it is empty.
 * The ref is the `<input>`.
 */
export const QuickAddField = forwardRef<HTMLInputElement, QuickAddFieldProps>(function QuickAddField(
  {
    value,
    onChange,
    onSubmit,
    placeholder = '할 일 추가 (예: 기획서 초안 내일 #업무 !높음)',
    autoFocus,
    busy = false,
    canSubmit = true,
    onHelpToggle,
    helpOpen = false,
    onKeyDown,
    onFocus,
    onBlur,
    className,
  },
  ref,
) {
  const input = useRef<HTMLInputElement>(null);
  useImperativeHandle(ref, () => input.current as HTMLInputElement, []);
  const typing = !!value.trim();

  return (
    <div
      className={cx(s.field, className)}
      onMouseDown={(e) => {
        // Clicking the padding / icon area focuses the text field.
        if (!(e.target as HTMLElement).closest('button, input')) {
          e.preventDefault();
          input.current?.focus();
        }
      }}
    >
      <span className={s.plus} aria-hidden="true">
        {busy ? <Spinner /> : <Icon name="plus" size={16} strokeWidth={2} />}
      </span>
      <input
        ref={input}
        className={s.input}
        value={value}
        autoFocus={autoFocus}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onFocus={onFocus}
        onBlur={onBlur}
        onKeyDown={(e) => {
          onKeyDown?.(e);
          if (e.defaultPrevented) return;
          // Not isEnter(): Safari reports the Enter that finishes a Hangul syllable as keyCode 229
          // with isComposing false, and quick add has always taken that press as "add".
          if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
            e.preventDefault();
            onSubmit();
          }
          if (e.key === 'Escape') {
            if (value) onChange('');
            else input.current?.blur();
          }
        }}
        aria-label="새 작업"
      />
      {typing ? (
        <button
          type="button"
          className={s.submit}
          disabled={busy || !canSubmit}
          onMouseDown={keepFocus}
          onClick={() => onSubmit()}
          aria-label="추가"
          {...tip(canSubmit ? '추가' : '제목을 함께 적어주세요', { side: 'top', kbd: canSubmit ? '↵' : undefined })}
        >
          <Icon name="arrowUp" size={16} strokeWidth={2.25} />
        </button>
      ) : (
        onHelpToggle && (
          <button
            type="button"
            className={s.helpBtn}
            data-active={helpOpen}
            aria-expanded={helpOpen}
            aria-label="입력 도움말"
            onMouseDown={keepFocus}
            onClick={() => {
              onHelpToggle();
              input.current?.focus();
            }}
            {...tip(helpOpen ? '도움말 닫기' : '날짜, #프로젝트, !우선순위를 한 줄에 적을 수 있어요', { side: 'top' })}
          >
            <span className={s.helpGlyph} aria-hidden="true">
              ?
            </span>
            <span className={s.helpLabel}>입력 도움말</span>
          </button>
        )
      )}
    </div>
  );
});

// ───────────────────────────── parsed chips

/** What a piece of the line was read as (the same kinds as core's quick-add parser). */
export type QuickAddChipKind = 'date' | 'time' | 'project' | 'priority' | 'fixed' | 'estimate';

const CHIP_ICON: Record<QuickAddChipKind, IconName> = {
  date: 'calendar',
  time: 'clock',
  project: 'hash',
  priority: 'flag',
  estimate: 'timer',
  fixed: 'pin',
};

export interface QuickAddChipData {
  kind: QuickAddChipKind;
  /** Already formatted: "내일 · 11/26", "오후 3:00", "제품 런칭", "새 프로젝트 “홍보”", "우선순위 높음". */
  label: string;
  /** info for date/time, outline for project/fixed, danger/warn/secondary by priority, secondary for estimate. */
  tone: BadgeTone;
  /** Hue of an existing project (`blue` …): its swatch replaces the # icon. Leave out for a new project. */
  projectColor?: string;
}

export type QuickAddChipProps = QuickAddChipData & {
  /** Undo the reading and keep that text in the title. */
  onDismiss?: () => void;
};

/** One parsed token. Pressing it cancels the reading. */
export function QuickAddChip({ kind, label, tone, projectColor, onDismiss }: QuickAddChipProps) {
  return (
    <Badge asChild tone={tone} className={s.chip}>
      <button
        type="button"
        data-kind={kind}
        aria-label={`${label} 인식 취소`}
        {...tip('누르면 인식을 취소하고 제목에 그대로 둬요', { side: 'bottom' })}
        onMouseDown={keepFocus}
        onClick={() => onDismiss?.()}
      >
        {projectColor ? <Dot project={projectColor} /> : <Icon name={CHIP_ICON[kind]} size={12} />}
        {label}
        <Icon name="x" size={12} className={s.chipX} />
      </button>
    </Badge>
  );
}

/** The date a line without one goes to ("오늘" on 오늘): dashed, not removable. */
export function QuickAddDefaultChip({ label }: { label: string }) {
  return (
    <Badge tone="outline" className={s.chip} data-kind="default" {...tip('날짜를 적지 않으면 이 날짜로 들어가요', { side: 'bottom' })}>
      <Icon name="calendar" size={12} />
      {label}
      <span className={s.chipNote}>기본</span>
    </Badge>
  );
}

export type QuickAddOddsTone = 'ok' | 'warn' | 'danger' | 'muted';

export interface QuickAddOdds {
  /** Chance to finish by the typed date, formatted: "72%". */
  percent: string;
  /** ok ≥ 80%, warn ≥ 50%, danger below. */
  tone: QuickAddOddsTone;
  /** Other tasks this one would put at risk. */
  harmed: number;
  /** False when there is no estimate and a typical length was used. */
  estimated: boolean;
}

/** "제때 72%": can the typed date be kept? Pressing it opens the 약속하기 전에 check. */
export function QuickAddOddsChip({ percent, tone, harmed, estimated, onClick }: QuickAddOdds & { onClick?: () => void }) {
  return (
    <Badge asChild className={cx(s.chip, s.oddsChip)}>
      <button
        type="button"
        data-odds={tone}
        onMouseDown={keepFocus}
        onClick={() => onClick?.()}
        {...tip(
          harmed
            ? `다른 작업 ${harmed}개가 위험해져요 · 눌러서 가능한 날짜 보기`
            : `${estimated ? '' : '예상 시간이 없어 평소 길이로 계산 · '}눌러서 가능한 날짜 보기`,
          { side: 'bottom' },
        )}
      >
        <Icon name="target" size={12} />
        제때 {percent}
        {harmed > 0 && <span className={s.chipNote}>밀리는 일 {harmed}</span>}
      </button>
    </Badge>
  );
}

export interface QuickAddChipsProps {
  /** The parsed tokens, in the order they were typed. */
  chips?: QuickAddChipData[];
  onDismiss?: (chip: QuickAddChipData, index: number) => void;
  /** Formatted default date ("오늘") when the line has no date of its own. */
  defaultDate?: string | null;
  odds?: QuickAddOdds | null;
  onOddsClick?: () => void;
}

/** The row under the field saying how the line was read. Render it only when it has something to show. */
export function QuickAddChips({ chips = [], onDismiss, defaultDate, odds, onOddsClick }: QuickAddChipsProps) {
  return (
    <div className={s.chips}>
      {chips.map((c, i) => (
        <QuickAddChip key={`${c.kind}-${i}`} {...c} onDismiss={() => onDismiss?.(c, i)} />
      ))}
      {defaultDate && <QuickAddDefaultChip label={defaultDate} />}
      {odds && <QuickAddOddsChip {...odds} onClick={onOddsClick} />}
    </div>
  );
}

// ───────────────────────────── Jev suggestions

export type QuickAddJevKind = 'project' | 'priority' | 'fixed';

export interface QuickAddJevOffer {
  kind: QuickAddJevKind;
  /** "제품 런칭", "우선순위 보통", "고정 일정". */
  label: string;
  /** 0–1, shown in the tooltip. */
  confidence: number;
  /** Taken: it will be applied when the task is added. */
  on: boolean;
  /** Hue of the suggested project. */
  projectColor?: string;
}

export interface QuickAddJevRowProps {
  offers: QuickAddJevOffer[];
  /** Jev is reading the line: a spinner replaces its mark. */
  thinking?: boolean;
  onToggle?: (kind: QuickAddJevKind) => void;
}

/**
 * Jev's guesses for what the line left open (project, priority, fixed). Each is a toggle; Tab in the
 * field takes them all (the app handles that key). Polite live region.
 */
export function QuickAddJevRow({ offers, thinking = false, onToggle }: QuickAddJevRowProps) {
  return (
    <div className={s.jevRow} aria-live="polite">
      <span className={s.jevLabel} data-busy={thinking || undefined}>
        {/* hidden: decoration inside a live region, the row itself says what is happening */}
        {thinking ? <Spinner className={s.jevSpin} aria-hidden="true" /> : <Icon name="scale" size={13} />}
        Jev
      </span>
      {offers.map((o) => (
        <Badge asChild key={o.kind} className={cx(s.chip, s.jevChip)}>
          <button
            type="button"
            data-on={o.on || undefined}
            aria-pressed={o.on}
            onMouseDown={keepFocus}
            onClick={() => onToggle?.(o.kind)}
            {...tip(o.on ? '누르면 제안을 빼요' : `누르면 적용해요 · 확신 ${Math.round(o.confidence * 100)}%`, { side: 'bottom' })}
          >
            {o.projectColor ? <Dot project={o.projectColor} /> : <Icon name={o.kind === 'fixed' ? 'pin' : 'flag'} size={12} />}
            {o.label}
            {o.on ? <Icon name="check" size={12} strokeWidth={2.6} /> : <Icon name="plus" size={12} />}
          </button>
        </Badge>
      ))}
      {offers.some((o) => !o.on) && (
        <span className={s.jevHint}>
          <Kbd>Tab</Kbd> 모두 적용
        </span>
      )}
    </div>
  );
}

// ───────────────────────────── syntax help

export interface QuickAddSyntaxHelpProps {
  /** Shows a header with a close button (the inline "?" panel). The modal leaves it out. */
  onClose?: () => void;
}

/** Syntax cheat-sheet shared by the modal (always shown) and the inline "?" toggle. */
export function QuickAddSyntaxHelp({ onClose }: QuickAddSyntaxHelpProps) {
  return (
    <div className={s.help}>
      {onClose && (
        <div className={s.helpHead}>
          <span>이렇게 적으면 알아서 정리돼요</span>
          <IconButton onMouseDown={keepFocus} onClick={() => onClose()} aria-label="도움말 닫기">
            <Icon name="x" size={14} />
          </IconButton>
        </div>
      )}
      <dl className={s.helpList}>
        <div className={s.helpRow}>
          <dt>
            <Icon name="calendar" size={13} /> 날짜
          </dt>
          <dd>
            <code>오늘</code> <code>내일</code> <code>금요일</code> <code>다음 주 수요일</code> <code>11/20</code> <code>3일 후</code>{' '}
            <code>11/20~11/22</code>
          </dd>
        </div>
        <div className={s.helpRow}>
          <dt>
            <Icon name="clock" size={13} /> 시각
          </dt>
          <dd>
            <code>오후 3시</code> <code>15:30</code> <code>3시 반</code> <code>10시~11시</code>{' '}
            <span className={s.helpNote}>날짜 없이 쓰면 다가오는 그 시각</span>
          </dd>
        </div>
        <div className={s.helpRow}>
          <dt>
            <Icon name="hash" size={13} /> 프로젝트
          </dt>
          <dd>
            <code>#업무</code> <span className={s.helpNote}>없는 이름이면 새로 만들어요</span>
          </dd>
        </div>
        <div className={s.helpRow}>
          <dt>
            <Icon name="flag" size={13} /> 우선순위
          </dt>
          <dd>
            <code>!높음</code> <code>!보통</code> <code>!낮음</code>
          </dd>
        </div>
        <div className={s.helpRow}>
          <dt>
            <Icon name="timer" size={13} /> 예상 시간
          </dt>
          <dd>
            <code>~30분</code> <code>~1h30m</code> <code>~2시간</code> <span className={s.helpNote}>하루 계획과 완료 확률에 써요</span>
          </dd>
        </div>
        <div className={s.helpRow}>
          <dt>
            <Icon name="pin" size={13} /> 고정 일정
          </dt>
          <dd>
            <code>@고정</code> <span className={s.helpNote}>움직이지 않는 약속·마감</span>
          </dd>
        </div>
      </dl>
      <div className={s.helpFoot}>
        예: <span className={s.helpExample}>기획서 초안 내일 오후 3시 #업무 !높음</span> · 입력창 아래에 뜬 항목을 누르면 인식을 취소해요
      </div>
    </div>
  );
}
