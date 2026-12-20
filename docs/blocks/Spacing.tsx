import { useLayoutEffect, useState, type ReactNode } from 'react';
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Avatar,
  Badge,
  Button,
  Card,
  CardDescription,
  CardHeader,
  CardTitle,
  Icon,
  IconButton,
  Input,
  Kbd,
  MenuHint,
  MenuItem,
  PopoverSurface,
  Segment,
  SegmentedControl,
  Stat,
} from '../../src';
import { Block } from './Layout';
import s from './docs.module.css';
import { readVar } from './theme';

function useVar(name: string): string {
  const [value, setValue] = useState('');
  useLayoutEffect(() => setValue(readVar(name)), [name]);
  return value;
}

const GRID = [2, 4, 6, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48];

/** The spacing grid: 2px steps below 16, 4px steps from 16 up. */
export function SpacingScale() {
  return (
    <Block>
      <div style={{ display: 'grid', gap: 6 }}>
        {GRID.map((n) => (
          <div key={n} style={{ display: 'grid', gridTemplateColumns: '48px 1fr', alignItems: 'center', gap: 12 }}>
            <span className={s.mono} style={{ textAlign: 'right' }}>
              {n}
            </span>
            <span style={{ display: 'block', width: n * 4, maxWidth: '100%', height: 12, borderRadius: 2, background: n < 16 ? 'var(--text-3)' : 'var(--text)' }} />
          </div>
        ))}
      </div>
      <div className={s.note} style={{ marginTop: 12 }}>
        막대는 실제 값의 4배 길이예요. 회색은 2px 단위(16 미만), 검은색은 4px 단위(16 이상).
      </div>
    </Block>
  );
}

function Ruler({ token }: { token: string }) {
  return (
    <span
      aria-hidden="true"
      style={{
        display: 'inline-flex',
        justifyContent: 'center',
        width: 6,
        height: `var(${token})`,
        borderTop: '1px solid var(--text-3)',
        borderBottom: '1px solid var(--text-3)',
        flexShrink: 0,
      }}
    >
      <span style={{ width: 1, background: 'var(--text-3)' }} />
    </span>
  );
}

function SizeRow({ token, role, children }: { token: string; role: string; children: ReactNode }) {
  const value = useVar(token);
  return (
    <div className={s.row}>
      <div className={s.rowLabel}>
        <span className={s.mono}>{token}</span>
        <span className={s.muted}>{value}</span>
        <span className={s.note}>{role}</span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
        <Ruler token={token} />
        {children}
      </div>
    </div>
  );
}

/** Control heights, with the real controls that use each one. */
export function ControlHeights() {
  return (
    <Block>
      <div className={s.rows}>
        <SizeRow token="--control-xs" role="아주 작은 버튼, 행 안의 보조 동작">
          <Button variant="outline" size="xs">
            하루 미루기
          </Button>
        </SizeRow>
        <SizeRow token="--control-sm" role="작은 버튼, 아이콘 버튼, 작은 세그먼트">
          <Button variant="outline" size="sm">
            필터
          </Button>
          <IconButton aria-label="더 보기">
            <Icon name="more" />
          </IconButton>
          <SegmentedControl size="sm" role="group" aria-label="기간">
            <Segment aria-pressed>주</Segment>
            <Segment aria-pressed={false}>월</Segment>
          </SegmentedControl>
        </SizeRow>
        <SizeRow token="--control" role="기본 버튼, 입력칸, 메뉴 행, 세그먼트">
          <Button variant="primary">저장</Button>
          <Input aria-label="작업 이름" defaultValue="디자인 시안" style={{ width: 180 }} />
        </SizeRow>
        <SizeRow token="--control-lg" role="큰 버튼, 첫 화면의 주요 동작">
          <Button variant="primary" size="lg">
            시작하기
          </Button>
        </SizeRow>
      </div>
    </Block>
  );
}

function InsetDemo({ token, role, children }: { token: string; role: string; children: ReactNode }) {
  const value = useVar(token);
  return (
    <div className={s.row} style={{ alignItems: 'start' }}>
      <div className={s.rowLabel}>
        <span className={s.mono}>{token}</span>
        <span className={s.muted}>{value}</span>
        <span className={s.note}>{role}</span>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 16, alignItems: 'start' }}>
        <div style={{ padding: `var(${token})`, background: 'var(--surface-3)', borderRadius: 'var(--radius-lg)' }}>
          <div style={{ height: 40, borderRadius: 'var(--radius-sm)', background: 'var(--bg)', display: 'grid', placeItems: 'center' }}>
            <span className={s.muted}>내용</span>
          </div>
        </div>
        {children}
      </div>
    </div>
  );
}

/** The three panel insets, each next to a real panel that uses it. */
export function Insets() {
  return (
    <Block>
      <div className={s.rows}>
        <InsetDemo token="--inset-sm" role="안내 블록, 얇은 띠">
          <Alert tone="warn">
            <Icon name="alert" />
            <AlertTitle>여유가 하루 남았어요</AlertTitle>
            <AlertDescription>마감 11월 28일 (토)</AlertDescription>
          </Alert>
        </InsetDemo>
        <InsetDemo token="--inset" role="요약 타일">
          <Stat
            label="오늘 남은 작업"
            value="5"
            meta="예상 6시간"
            style={{ padding: 'var(--inset)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)' }}
          />
        </InsetDemo>
        <InsetDemo token="--inset-lg" role="카드">
          <Card>
            <CardHeader style={{ paddingBottom: 20 }}>
              <CardTitle>제품 런칭</CardTitle>
              <CardDescription>남은 작업 12개</CardDescription>
            </CardHeader>
          </Card>
        </InsetDemo>
      </div>
    </Block>
  );
}

const RADII: { token: string; role: string; example: ReactNode }[] = [
  {
    token: '--radius-xs',
    role: '태그, 배지, 키',
    example: (
      <>
        <Badge tone="danger">2일 지남</Badge>
        <Kbd>N</Kbd>
      </>
    ),
  },
  {
    token: '--radius-sm',
    role: '작은 컨트롤, 스켈레톤, 블록 안의 작은 면',
    example: <span style={{ display: 'inline-block', width: 120, height: 14, borderRadius: 'var(--radius-sm)', background: 'var(--surface-2)' }} />,
  },
  { token: '--radius', role: '목록 행, 입력칸, 메뉴 항목, 툴팁', example: <Input aria-label="작업 이름" defaultValue="디자인 시안" style={{ width: 160 }} /> },
  {
    token: '--radius-lg',
    role: '카드, 팝오버, 안내 블록',
    example: <span style={{ display: 'inline-block', width: 120, height: 56, borderRadius: 'var(--radius-lg)', border: '1px solid var(--border)' }} />,
  },
  {
    token: '--radius-xl',
    role: '대화상자, 아래에서 올라오는 시트',
    example: <span style={{ display: 'inline-block', width: 140, height: 72, borderRadius: 'var(--radius-xl)', boxShadow: '0 0 0 1px var(--border-strong)' }} />,
  },
  {
    token: '--radius-full',
    role: '버튼, 세그먼트, 아바타',
    example: (
      <>
        <Button variant="outline" size="sm">
          취소
        </Button>
        <Avatar name="김하늘" size="sm" />
      </>
    ),
  },
];

/** The radius scale on real shapes: smaller things, smaller corners. */
export function RadiusScale() {
  return (
    <Block>
      <div className={s.grid} style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))' }}>
        {RADII.map((r) => (
          <RadiusTile key={r.token} {...r} />
        ))}
      </div>
    </Block>
  );
}

function RadiusTile({ token, role, example }: { token: string; role: string; example: ReactNode }) {
  const value = useVar(token);
  return (
    <div className={s.tile}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10, height: 112, borderBottom: '1px solid var(--border)' }}>
        <span
          aria-hidden="true"
          style={{ width: 56, height: 56, borderTopLeftRadius: `var(${token})`, borderTop: '2px solid var(--text)', borderLeft: '2px solid var(--text)', flexShrink: 0 }}
        />
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>{example}</div>
      </div>
      <div className={s.tileBody}>
        <div className={s.tileHead}>
          <span className={s.mono}>{token}</span>
          <span className={s.muted}>{value}</span>
        </div>
        <span className={s.note}>{role}</span>
      </div>
    </div>
  );
}

/** A popover (16px corners, 6px padding) holding menu rows with 10px corners: 16 - 6 = 10. */
export function Concentric() {
  return (
    <Block>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 24 }}>
        <PopoverSurface style={{ position: 'relative', width: 240, animation: 'none' }}>
          <MenuItem active>
            <Icon name="postpone" /> 하루 미루기 <MenuHint>D</MenuHint>
          </MenuItem>
          <MenuItem>
            <Icon name="calendar" /> 날짜 바꾸기
          </MenuItem>
        </PopoverSurface>
        <div className={s.note} style={{ maxWidth: 320 }}>
          바깥 모서리 16px(<code>--radius-lg</code>)에서 안쪽 여백 6px을 빼면 안쪽 모서리 10px(<code>--radius</code>)이 돼요. 두 모서리가 나란히 휘어서
          겹쳐 보이지 않아요.
        </div>
      </div>
    </Block>
  );
}
