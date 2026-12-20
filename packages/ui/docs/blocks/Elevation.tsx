import { useLayoutEffect, useState } from 'react';
import { Badge, Card, CardDescription, CardHeader, CardTitle, Dot, Icon, MenuHint, MenuItem, PopoverSurface } from '../../src';
import { Block } from './Layout';
import s from './docs.module.css';
import { currentScheme, readVar, resolveLightDark, useThemeVersion } from './theme';

const SHADOWS: { token: string; role: string; resting: boolean }[] = [
  { token: '--shadow-xs', role: '없음(none). 가만히 있는 면의 기본값', resting: true },
  { token: '--shadow-card', role: '테두리선 1px만. 카드처럼 가만히 있는 면에 테두리 대신 쓸 때', resting: true },
  { token: '--shadow-sm', role: '테두리선과 1px 그림자. 라이브러리 안에서는 쓰는 곳이 없어요. 쓰기 전에 --shadow-card로 충분한지 봅니다', resting: false },
  { token: '--shadow-md', role: '팝오버, 메뉴, 툴팁, 선택 막대처럼 화면 위에 떠 있는 것 (--shadow-lg와 같음)', resting: false },
  { token: '--shadow-lift', role: '끌어서 옮기는 중인 카드나 행. 놓으면 원래대로 돌아가요', resting: false },
  { token: '--shadow-xl', role: '대화상자와 시트. 가장 위에 뜨는 층', resting: false },
];

function ShadowTile({ token, role, resting }: { token: string; role: string; resting: boolean }) {
  const version = useThemeVersion();
  const [value, setValue] = useState('');
  useLayoutEffect(() => setValue(resolveLightDark(readVar(token), currentScheme())), [version, token]);
  return (
    <div className={s.tile}>
      <div style={{ padding: 28, borderBottom: '1px solid var(--border)' }}>
        <div style={{ height: 72, borderRadius: 'var(--radius-lg)', background: 'var(--surface)', boxShadow: `var(${token})` }} />
      </div>
      <div className={s.tileBody}>
        <div className={s.tileHead}>
          <span className={s.mono}>{token}</span>
          <Badge tone={resting ? 'secondary' : 'outline'}>{resting ? '가만히 있는 면' : '떠 있는 것'}</Badge>
        </div>
        <span className={s.note}>{role}</span>
        <span className={s.pair}>{value}</span>
      </div>
    </div>
  );
}

/** Every shadow token on the same surface, with where each one is allowed. */
export function ShadowScale() {
  return (
    <Block>
      <div className={s.grid} style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(240px, 1fr))' }}>
        {SHADOWS.map((t) => (
          <ShadowTile key={t.token} {...t} />
        ))}
      </div>
    </Block>
  );
}

/** A resting card (hairline only) with a menu floating over its corner (shadow-md). */
export function Layers() {
  return (
    <Block>
      <div style={{ position: 'relative', height: 220, maxWidth: 520 }}>
        <Card style={{ position: 'absolute', inset: '0 120px 40px 0' }}>
          <CardHeader style={{ paddingBottom: 20 }}>
            <CardTitle>
              <Dot project="blue" /> 제품 런칭
            </CardTitle>
            <CardDescription>남은 작업 12개 · 마감 11월 28일 (토)</CardDescription>
          </CardHeader>
        </Card>
        <PopoverSurface style={{ position: 'absolute', top: 76, right: 0, left: 'auto', width: 240, animation: 'none' }}>
          <MenuItem active>
            <Icon name="postpone" /> 하루 미루기 <MenuHint>D</MenuHint>
          </MenuItem>
          <MenuItem>
            <Icon name="calendar" /> 날짜 바꾸기
          </MenuItem>
          <MenuItem tone="danger">
            <Icon name="trash" /> 휴지통으로
          </MenuItem>
        </PopoverSurface>
      </div>
    </Block>
  );
}
