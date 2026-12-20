import type { Meta, StoryObj } from '@storybook/react-vite';
import { Icon } from '../../icons/Icon';
import { Badge, Chip } from './Badge';

const meta = {
  title: '컴포넌트/Badge',
  component: Badge,
  args: { children: '2일 지남', tone: 'danger' },
  argTypes: {
    tone: { control: 'inline-radio', options: [undefined, 'default', 'secondary', 'outline', 'danger', 'warn', 'ok', 'info'] },
  },
  parameters: {
    docs: {
      description: {
        component:
          '20px 높이의 작은 표시: 개수, 상태, 지연 일수, 확률. 색은 의미가 있을 때만 씁니다(`danger` 지남·충돌, `warn` 밀림·여유 없음, `ok` 완료·순조, `info` 진행 중). 앞에 점을 붙인 알약 모양 상태 칩은 만들지 않습니다. 누를 수 있는 것에는 쓰지 않고(Button을 씁니다), 팀 이름처럼 의미 없는 메타 정보는 `Chip`을 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Badge>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Tones: Story = {
  name: '톤',
  render: () => (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
      <Badge>톤 없음</Badge>
      <Badge tone="default">12</Badge>
      <Badge tone="secondary">보관됨</Badge>
      <Badge tone="outline">초안</Badge>
      <Badge tone="danger">2일 지남</Badge>
      <Badge tone="warn">여유 없음</Badge>
      <Badge tone="ok">완료</Badge>
      <Badge tone="info">진행 중</Badge>
    </div>
  ),
};

export const WithIcon: Story = {
  name: '아이콘과 함께',
  render: () => (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
      <Badge tone="warn">
        <Icon name="postpone" size={12} /> 2회 미룸
      </Badge>
      <Badge tone="danger">
        <Icon name="trendingUp" size={12} /> +2일
      </Badge>
      <Badge tone="outline">
        <Icon name="clock" size={12} /> 3시간
      </Badge>
      <Badge tone="ok">
        <Icon name="target" size={12} /> 85%
      </Badge>
    </div>
  ),
};

export const InContext: Story = {
  name: '작업 행 안에서',
  render: () => (
    <div style={{ display: 'grid', gap: 4, width: 440, fontSize: 'var(--fs-base)' }}>
      {[
        { title: '디자인 시안', due: '11월 24일 (화)', badge: <Badge tone="danger">2일 지남</Badge> },
        { title: 'QA 체크리스트', due: '11월 27일 (금)', badge: <Badge tone="warn">여유 없음</Badge> },
        { title: '런칭 공지 초안', due: '11월 28일 (토)', badge: <Badge tone="info">진행 중</Badge> },
        { title: '가격표 확정', due: '11월 20일 (금)', badge: <Badge tone="ok">완료</Badge> },
      ].map((row) => (
        <div key={row.title} style={{ display: 'flex', alignItems: 'center', gap: 10, height: 'var(--control)', padding: '0 12px' }}>
          <span style={{ flex: 1 }}>{row.title}</span>
          <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{row.due}</span>
          {row.badge}
        </div>
      ))}
    </div>
  ),
};

export const Chips: Story = {
  name: 'Chip',
  render: () => (
    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
      <Chip>디자인팀</Chip>
      <Chip>
        <Icon name="users" size={12} /> 4명
      </Chip>
      <Chip>+3</Chip>
    </div>
  ),
  parameters: {
    docs: { description: { story: '의미 색이 없는 메타 정보. 팀 이름, 인원, 넘친 개수에 씁니다.' } },
  },
};

export const AsLink: Story = {
  name: '링크로 (asChild)',
  render: () => (
    <Badge asChild tone="danger">
      <a href="#overdue" onClick={(e) => e.preventDefault()}>
        마감 지남 2
      </a>
    </Badge>
  ),
  parameters: {
    docs: { description: { story: '배지 자체가 목록으로 가는 링크일 때 `asChild`로 `<a>`에 같은 모양을 입혀요. 누를 수 있다는 걸 알 수 있게 둘레 글자로도 안내합니다.' } },
  },
};

export const LongText: Story = {
  name: '긴 문장',
  render: () => (
    <div style={{ display: 'flex', gap: 8, width: 200, flexWrap: 'wrap' }}>
      <Badge tone="warn">마감 전에 끝낼 확률 낮음</Badge>
      <Chip>제품 런칭 준비 태스크포스</Chip>
    </div>
  ),
  parameters: {
    docs: { description: { story: '줄바꿈하지 않아요. 문구는 짧게 쓰고, 길어질 것 같으면 Badge 대신 글자로 씁니다.' } },
  },
};
