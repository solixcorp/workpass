import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Badge, Dot, PROJECT_COLORS, type BadgeTone } from '../../src';
import { Block } from './Layout';
import s from './docs.module.css';
import { contrast, formatColor, lightDarkPair, readVar, useThemeVersion } from './theme';

type Kind = 'fill' | 'text' | 'line';

export interface ColorToken {
  token: string;
  note?: ReactNode;
  kind?: Kind;
}

/** Reads the colour an element is actually drawn with, again whenever the theme flips. */
function useDrawnColor(kind: Kind, token: string) {
  const version = useThemeVersion();
  const ref = useRef<HTMLDivElement>(null);
  const [info, setInfo] = useState<{ value: string; pair: { light: string; dark: string } | null; ratio: number | null } | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const cs = getComputedStyle(el);
    const raw = kind === 'text' ? cs.color : kind === 'line' ? cs.borderTopColor : cs.backgroundColor;
    const base = getComputedStyle(el.parentElement ?? el).backgroundColor;
    setInfo({ value: formatColor(raw), pair: lightDarkPair(readVar(token)), ratio: kind === 'text' ? contrast(raw, base) : null });
  }, [version, kind, token]);
  return { ref, info };
}

function Pair({ pair }: { pair: { light: string; dark: string } | null }) {
  if (!pair) return <span className={s.pair}>테마와 관계없이 같음</span>;
  return (
    <span className={s.pair}>
      라이트 {pair.light} · 다크 {pair.dark}
    </span>
  );
}

function ColorTile({ token, note, kind = 'fill' }: ColorToken) {
  const { ref, info } = useDrawnColor(kind, token);
  const v = `var(${token})`;
  return (
    <div className={s.tile}>
      {kind === 'fill' && <div ref={ref} className={s.swatch} style={{ background: v }} />}
      {kind === 'text' && (
        <div className={s.swatch} style={{ display: 'flex', alignItems: 'center', padding: '0 14px', background: 'var(--bg)' }}>
          <div ref={ref} style={{ color: v, fontSize: 'var(--fs-xl)', fontWeight: 500 }}>
            디자인 시안 Aa 28
          </div>
        </div>
      )}
      {kind === 'line' && (
        <div className={s.swatch} style={{ display: 'grid', placeItems: 'center', background: 'var(--bg)' }}>
          <div ref={ref} style={{ width: '64%', height: 36, border: `1px solid ${v}`, borderRadius: 'var(--radius)' }} />
        </div>
      )}
      <div className={s.tileBody}>
        <div className={s.tileHead}>
          <span className={s.mono}>{token}</span>
          {info?.ratio != null && <span className={s.muted}>{info.ratio.toFixed(1)}:1</span>}
        </div>
        <span className={s.pair} style={{ color: 'var(--text-2)' }}>
          {info?.value ?? ''}
        </span>
        {info && <Pair pair={info.pair} />}
        {note && <span className={s.note}>{note}</span>}
      </div>
    </div>
  );
}

/** A grid of colour tokens, each drawn live and labelled with the value in use. */
export function ColorGrid({ tokens }: { tokens: ColorToken[] }) {
  return (
    <Block>
      <div className={s.grid}>
        {tokens.map((t) => (
          <ColorTile key={t.token} {...t} />
        ))}
      </div>
    </Block>
  );
}

const MEANINGS: { key: 'danger' | 'warn' | 'ok' | 'info'; label: string; sample: string; tone: BadgeTone }[] = [
  { key: 'danger', label: '마감 지남 · 일정 충돌', sample: '2일 지남', tone: 'danger' },
  { key: 'warn', label: '밀리는 중 · 여유 없음', sample: '여유 없음', tone: 'warn' },
  { key: 'ok', label: '완료 · 일정 안', sample: '완료', tone: 'ok' },
  { key: 'info', label: '진행 중 · 안내', sample: '진행 중', tone: 'info' },
];

/** The four meanings, each as ink, text and soft fill, with a sample of how they appear together. */
export function SemanticColors() {
  return (
    <Block>
      <div className={s.rows}>
        {MEANINGS.map((m) => (
          <div key={m.key} className={s.row} style={{ alignItems: 'start' }}>
            <div className={s.rowLabel}>
              <span style={{ fontWeight: 600 }}>{m.key}</span>
              <span className={s.note}>{m.label}</span>
              <div
                style={{
                  marginTop: 8,
                  padding: 'var(--inset-sm)',
                  borderRadius: 'var(--radius)',
                  background: `var(--${m.key}-soft)`,
                  display: 'grid',
                  gap: 6,
                  justifyItems: 'start',
                }}
              >
                <span style={{ color: `var(--${m.key}-text)`, fontSize: 'var(--fs-sm)', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <Dot tone={m.key} /> 디자인 시안
                </span>
                <Badge tone={m.tone}>{m.sample}</Badge>
              </div>
            </div>
            <div className={s.grid} style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))' }}>
              <ColorTile token={`--${m.key}`} note="점, 아이콘, 막대처럼 작은 표시" />
              <ColorTile token={`--${m.key}-text`} kind="text" note="글자. 연한 바탕 위에서도 읽혀요" />
              <ColorTile token={`--${m.key}-soft`} note="안내 블록과 위험 행의 옅은 바탕" />
            </div>
          </div>
        ))}
      </div>
    </Block>
  );
}

function ProjectRow({ hue }: { hue: string }) {
  const version = useThemeVersion();
  const ink = useRef<HTMLSpanElement>(null);
  const [value, setValue] = useState('');
  useLayoutEffect(() => {
    if (ink.current) setValue(formatColor(getComputedStyle(ink.current).backgroundColor));
  }, [version]);
  return (
    <div className={s.tr} role="row" style={{ gridTemplateColumns: '88px 72px 1fr 1fr 1fr', alignItems: 'center' }}>
      <div role="cell" className={s.mono}>
        {hue}
      </div>
      <div role="cell" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <span ref={ink} style={{ display: 'inline-block', width: 20, height: 20, borderRadius: 'var(--radius-xs)', background: `var(--c-${hue})` }} />
        <Dot project={hue} />
      </div>
      <div role="cell">
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            height: 20,
            padding: '0 6px',
            borderRadius: 'var(--radius-xs)',
            background: `var(--c-${hue}-bg)`,
            color: `var(--c-${hue}-text)`,
            fontSize: 'var(--fs-xs)',
            fontWeight: 500,
          }}
        >
          제품 런칭
        </span>
      </div>
      <div role="cell">
        <span
          style={{
            display: 'block',
            height: 28,
            borderRadius: 'var(--radius-sm)',
            background: `var(--c-${hue}-soft)`,
            boxShadow: 'inset 0 0 0 1px var(--border)',
          }}
        />
      </div>
      <div role="cell" className={s.pair}>
        {value}
      </div>
    </div>
  );
}

/** The ten project hues: ink (dot), tag (bg + text) and soft block tint. */
export function ProjectColors() {
  return (
    <Block>
      <div className={s.table} role="table">
        <div className={s.tr} role="row" style={{ gridTemplateColumns: '88px 72px 1fr 1fr 1fr' }}>
          <div className={s.th} role="columnheader">
            이름
          </div>
          <div className={s.th} role="columnheader">
            <code>--c-*</code>
          </div>
          <div className={s.th} role="columnheader">
            <code>-bg</code> + <code>-text</code>
          </div>
          <div className={s.th} role="columnheader">
            <code>-soft</code>
          </div>
          <div className={s.th} role="columnheader">
            잉크 값
          </div>
        </div>
        {PROJECT_COLORS.map((hue) => (
          <ProjectRow key={hue} hue={hue} />
        ))}
      </div>
    </Block>
  );
}
