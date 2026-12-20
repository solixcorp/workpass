import { useMemo, useState } from 'react';
import { ICON_NAMES, Icon, Input, Segment, SegmentedControl, type IconName } from '../../src';
import { Block } from './Layout';
import s from './docs.module.css';

const SIZES = [14, 16, 18, 24] as const;

/** Every icon, searchable by name. Pressing a tile copies `<Icon name="…" />`. */
export function IconGallery() {
  const [query, setQuery] = useState('');
  const [size, setSize] = useState<(typeof SIZES)[number]>(16);
  const [copied, setCopied] = useState<IconName | null>(null);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? ICON_NAMES.filter((n) => n.toLowerCase().includes(q)) : ICON_NAMES;
  }, [query]);

  const copy = async (name: IconName) => {
    try {
      await navigator.clipboard.writeText(`<Icon name="${name}" />`);
      setCopied(name);
    } catch {
      setCopied(null);
    }
  };

  return (
    <Block>
      <div className={s.toolbar}>
        <Input type="search" aria-label="아이콘 이름 검색" placeholder="이름으로 찾기 (예: calendar)" value={query} onChange={(e) => setQuery(e.target.value)} />
        <SegmentedControl size="sm" role="group" aria-label="크기">
          {SIZES.map((n) => (
            <Segment key={n} aria-pressed={size === n} onClick={() => setSize(n)}>
              {n}
            </Segment>
          ))}
        </SegmentedControl>
      </div>
      <div className={s.muted} style={{ marginBottom: 12 }} aria-live="polite">
        {copied ? `<Icon name="${copied}" />를 복사했어요` : `${shown.length} / ${ICON_NAMES.length}개 · 누르면 코드를 복사해요`}
      </div>
      {shown.length ? (
        <div className={s.iconGrid}>
          {shown.map((name) => (
            <button key={name} type="button" className={s.iconTile} data-copied={copied === name} onClick={() => copy(name)} title={name}>
              <Icon name={name} size={size} />
              <span className={s.iconName}>{name}</span>
            </button>
          ))}
        </div>
      ) : (
        <div className={s.note} style={{ padding: '32px 0', textAlign: 'center' }}>
          "{query}"에 맞는 아이콘이 없어요
        </div>
      )}
    </Block>
  );
}

/** The three sizes in use, each in the kind of line it belongs to. */
export function IconSizes() {
  return (
    <Block>
      <div className={s.rows}>
        <div className={s.row}>
          <div className={s.rowLabel}>
            <span className={s.mono}>14</span>
            <span className={s.note}>촘촘한 메타 정보, 작은 버튼, 배지</span>
          </div>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>
            <Icon name="calendar" size={14} /> 11월 28일 (토)
            <Icon name="postpone" size={14} style={{ marginLeft: 8 }} /> 2회 미룸
          </span>
        </div>
        <div className={s.row}>
          <div className={s.rowLabel}>
            <span className={s.mono}>16 (기본)</span>
            <span className={s.note}>버튼, 메뉴 항목, 입력칸 옆</span>
          </div>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 'var(--fs-base)' }}>
            <Icon name="plus" /> 새 작업
          </span>
        </div>
        <div className={s.row}>
          <div className={s.rowLabel}>
            <span className={s.mono}>18</span>
            <span className={s.note}>사이드바 내비게이션</span>
          </div>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 'var(--fs-base)' }}>
            <Icon name="sun" size={18} /> 오늘
          </span>
        </div>
      </div>
    </Block>
  );
}
