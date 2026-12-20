import { useLayoutEffect, useState } from 'react';
import { Block } from './Layout';
import s from './docs.module.css';
import { readVar } from './theme';

/** Values of several custom properties, read once the page has its stylesheet. */
function useVars(names: string[]): Record<string, string> {
  const [values, setValues] = useState<Record<string, string>>({});
  const key = names.join('|');
  useLayoutEffect(() => {
    setValues(Object.fromEntries(key.split('|').map((n) => [n, readVar(n)])));
  }, [key]);
  return values;
}

const SCALE: { token: string; role: string; sample: string; weight: number; lh: number }[] = [
  { token: '--fs-display', role: '페이지 제목', sample: '제품 런칭', weight: 600, lh: 1.25 },
  { token: '--fs-3xl', role: '숫자 타일, 휴대폰의 페이지 제목', sample: '11/27 (금) · 85%', weight: 600, lh: 1.25 },
  { token: '--fs-2xl', role: '페이지 구역 제목', sample: '지금 밀리고 있는 일정', weight: 600, lh: 1.25 },
  { token: '--fs-xl', role: '대화상자 제목, 워크스페이스 이름', sample: '새 작업', weight: 600, lh: 1.25 },
  { token: '--fs-lg', role: '강조할 한 줄, 터치 기기의 입력칸', sample: '이번 주에 끝낼 작업이 5개 남았어요', weight: 500, lh: 1.45 },
  { token: '--fs-md', role: '카드·블록 제목, 페이지 첫 문단', sample: '제품 런칭 · 남은 작업 12개', weight: 600, lh: 1.45 },
  { token: '--fs-base', role: '본문, 작업 제목, 컨트롤, 사이드바', sample: '디자인 시안 최종본을 공유하고 피드백 받기', weight: 400, lh: 1.45 },
  { token: '--fs-sm', role: '보조 UI, 촘촘한 행, 작은 버튼', sample: '하루 미루기 · 날짜 바꾸기 · 링크 복사', weight: 500, lh: 1.45 },
  { token: '--fs-xs', role: '메타 정보, 설명, 태그', sample: '11월 28일 (토) · 2회 미룸 · 김하늘 외 2명', weight: 400, lh: 1.45 },
  { token: '--fs-2xs', role: '키 표시, 개수', sample: '⌘K · 12 · 대기 2', weight: 500, lh: 1.25 },
];

/** The ten type steps, each with its role and a sentence at that size. */
export function TypeScale() {
  const v = useVars(SCALE.map((r) => r.token));
  return (
    <Block>
      <div className={s.rows}>
        {SCALE.map((r) => (
          <div key={r.token} className={s.row}>
            <div className={s.rowLabel}>
              <span className={s.mono}>{r.token}</span>
              <span className={s.muted}>
                {v[r.token] ?? ''} · {r.weight}
              </span>
              <span className={s.note}>{r.role}</span>
            </div>
            <div
              style={{
                fontSize: `var(${r.token})`,
                fontWeight: r.weight,
                lineHeight: r.lh,
                letterSpacing: r.weight === 600 && r.lh === 1.25 ? '-0.01em' : undefined,
                fontVariantNumeric: 'tabular-nums',
                minWidth: 0,
              }}
            >
              {r.sample}
            </div>
          </div>
        ))}
      </div>
    </Block>
  );
}

const WEIGHTS = [
  { w: 400, role: '본문, 메타 정보, 설명' },
  { w: 500, role: '조작 요소, 이름표, 버튼, 배지' },
  { w: 600, role: '제목, 숫자, 고른 항목' },
];

export function Weights() {
  return (
    <Block>
      <div className={s.rows}>
        {WEIGHTS.map((r) => (
          <div key={r.w} className={s.row}>
            <div className={s.rowLabel}>
              <span className={s.mono}>{r.w}</span>
              <span className={s.note}>{r.role}</span>
            </div>
            <div style={{ fontSize: 'var(--fs-xl)', fontWeight: r.w }}>디자인 시안 최종본 공유</div>
          </div>
        ))}
      </div>
    </Block>
  );
}

const LEADING = [
  { lh: 1.25, role: '제목. 한두 줄이라 촘촘하게', size: 'var(--fs-xl)', weight: 600, text: '런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 문구 정리하기' },
  { lh: 1.45, role: 'UI 글자. 행, 버튼, 메뉴, 짧은 설명', size: 'var(--fs-base)', weight: 400, text: '"디자인 시안"이 이틀 밀리면 "QA 체크리스트"와 "런칭 공지 초안"도 함께 밀려요.' },
  {
    lh: 1.6,
    role: '읽는 문장. 메모, 안내, 문서',
    size: 'var(--fs-base)',
    weight: 400,
    text: '한글은 받침과 획 때문에 영문보다 줄 간격이 넉넉해야 편하게 읽혀요. 여러 줄 문단에는 1.6을 쓰고, 단어 중간에서 줄이 바뀌지 않게 keep-all로 끊어요.',
  },
];

export function LineHeights() {
  return (
    <Block>
      <div className={s.grid} style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(240px, 1fr))' }}>
        {LEADING.map((r) => (
          <div key={r.lh} className={s.tile}>
            <div style={{ padding: 'var(--inset)', fontSize: r.size, fontWeight: r.weight, lineHeight: r.lh, minHeight: 132 }}>{r.text}</div>
            <div className={s.tileBody} style={{ borderTop: '1px solid var(--border)' }}>
              <span className={s.mono}>line-height: {r.lh}</span>
              <span className={s.note}>{r.role}</span>
            </div>
          </div>
        ))}
      </div>
    </Block>
  );
}

export function FontStacks() {
  const v = useVars(['--font-sans', '--font-mono']);
  return (
    <Block>
      <div className={s.rows}>
        <div className={s.row}>
          <div className={s.rowLabel}>
            <span className={s.mono}>--font-sans</span>
            <span className={s.note}>모든 UI 글자</span>
          </div>
          <div style={{ display: 'grid', gap: 6 }}>
            <span style={{ fontSize: 'var(--fs-lg)' }}>오늘 할 일 5개 · Today 5 tasks · 0123456789</span>
            <span className={s.pair}>{v['--font-sans']}</span>
          </div>
        </div>
        <div className={s.row}>
          <div className={s.rowLabel}>
            <span className={s.mono}>--font-mono</span>
            <span className={s.note}>코드, 키, 토큰 이름</span>
          </div>
          <div style={{ display: 'grid', gap: 6 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--fs-base)' }}>{"import { Button } from 'noon-ui';"}</span>
            <span className={s.pair}>{v['--font-mono']}</span>
          </div>
        </div>
      </div>
    </Block>
  );
}
