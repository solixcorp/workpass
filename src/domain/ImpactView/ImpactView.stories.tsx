import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { ImpactView, type ImpactRow } from './ImpactView';

/* "디자인 시안" (#12) moves two days later; everything after it follows. */
const ROOT: ImpactRow = {
  id: 't12',
  number: 12,
  title: '디자인 시안',
  kind: 'root',
  depth: 0,
  label: '미룸',
  amount: '+2일',
  from: '11/24 (화)–25 (수)',
  to: '11/26 (목)–27 (금)',
};

const RIPPLE: ImpactRow[] = [
  ROOT,
  { id: 't13', number: 13, title: '개발 전달용 가이드 정리', kind: 'shifted', depth: 1, amount: '+2일', from: '11/26 (목)', to: '11/28 (토)' },
  { id: 't15', number: 15, title: '랜딩 페이지 구현', kind: 'shifted', depth: 2, amount: '+2일', from: '11/27 (금)–28 (토)', to: '11/29 (일)–30 (월)' },
  { id: 't16', number: 16, title: '런칭 리허설', kind: 'conflict', depth: 3, amount: '1일 초과', from: '11/30 (월)' },
  { id: 't17', number: 17, title: '보도자료 초안', kind: 'absorbed', depth: 1, amount: '여유 1일 남음', from: '12/3 (목)' },
  { id: 't18', number: 18, title: '사용자 인터뷰 정리', kind: 'unscheduled', depth: 1, amount: '+2일 대기', from: '날짜 없음' },
];

const meta = {
  title: '작업 화면/ImpactView',
  component: ImpactView,
  args: {
    headline: { tone: 'danger', text: '작업 3개가 최대 2일 밀려요 · 고정 일정 1개와 충돌해요' },
    counts: { delayed: 3, conflicts: 1, absorbed: 1 },
    slips: [{ id: 'p1', name: '제품 런칭', color: 'blue', from: '11/30 (월)', to: '12/2 (수)', shift: '+2일' }],
    rows: RIPPLE,
    onSelectTask: fn(),
  },
  decorators: [
    (Story) => (
      <div style={{ width: 640 }}>
        <Story />
      </div>
    ),
  ],
  parameters: {
    docs: {
      description: {
        component:
          '작업 하나를 미루거나 당기면 뒤따르는 일정이 어떻게 되는지 보여 줍니다. 위에는 한 줄 판단(영향 없음 ok · 밀림 warn · 고정 일정 충돌 danger), 그 아래 완료일이 바뀌는 프로젝트, 그리고 각 작업이 자기를 민 작업 바로 밑에 오는 파급 트리가 있습니다. 배지는 무슨 일이 생기는지, 오른쪽 숫자는 얼마나인지를 말합니다. 520px보다 좁으면 날짜가 제목 아래로 내려갑니다. 단순한 작업 목록에는 쓰지 마세요.',
      },
    },
  },
} satisfies Meta<typeof ImpactView>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Conflict: Story = { name: '고정 일정과 충돌' };

export const Slipping: Story = {
  name: '밀리기만 할 때',
  args: {
    headline: { tone: 'warn', text: '작업 2개가 최대 2일 밀려요' },
    counts: { delayed: 2, conflicts: 0, absorbed: 0 },
    rows: RIPPLE.slice(0, 3),
  },
};

export const NoEffect: Story = {
  name: '영향 없음',
  args: {
    headline: { tone: 'ok', text: '여유 시간이 흡수해서 다른 일정은 그대로예요' },
    counts: { delayed: 0, conflicts: 0, absorbed: 1 },
    slips: [],
    rows: [ROOT, RIPPLE[4]!],
  },
};

export const Bare: Story = {
  name: '목록만 (요약 없이)',
  args: {
    headline: undefined,
    counts: undefined,
    slips: [],
    rows: RIPPLE.slice(1).map((r) => ({ ...r, depth: Math.max(0, r.depth - 1) })),
  },
};

export const ReadOnly: Story = {
  name: '작업을 열 수 없을 때',
  args: { onSelectTask: undefined },
};

export const Narrow: Story = {
  name: '좁은 패널',
  decorators: [
    (Story) => (
      <div style={{ width: 360 }}>
        <Story />
      </div>
    ),
  ],
  args: {
    slips: [
      { id: 'p1', name: '제품 런칭', color: 'blue', from: '11/30 (월)', to: '12/2 (수)', shift: '+2일' },
      { id: 'p2', name: '하반기 브랜드 리뉴얼과 웹사이트 전면 개편', color: 'teal', from: '12/4 (금)', to: '12/7 (월)', shift: '+3일' },
    ],
    rows: RIPPLE.map((r) => (r.id === 't13' ? { ...r, title: '개발 전달용 가이드 정리와 컴포넌트 명세, 접근성 체크리스트 묶기' } : r)),
  },
};
