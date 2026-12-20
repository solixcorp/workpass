import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Badge } from '../Badge/Badge';
import { Button, IconButton } from '../Button/Button';
import { Dot } from '../Dot/Dot';
import { Progress } from '../Progress/Progress';
import { Stat } from '../Stat/Stat';
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from './Card';

const meta = {
  title: '컴포넌트/Card',
  component: Card,
  args: { onClick: fn() },
  parameters: {
    docs: {
      description: {
        component:
          '가만히 있는 면: 1px 테두리선, 16px 모서리, 그림자 없음. 안쪽 여백은 20px(`--inset-lg`)입니다. `CardHeader`(제목·설명·오른쪽 `CardAction`), `CardContent`, `CardFooter`를 필요한 만큼 조합합니다. 카드 전체가 링크나 버튼이면 `interactive`와 `asChild`를 씁니다. 목록의 행마다 카드를 씌우거나 카드 안에 카드를 넣지 않고, 위에 떠 있는 패널은 Popover나 Modal을 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Card>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  render: () => (
    <Card style={{ width: 400 }}>
      <CardHeader>
        <CardTitle>
          <Dot project="blue" /> 제품 런칭
        </CardTitle>
        <CardDescription>남은 작업 12개 · 마감 11월 28일 (토)</CardDescription>
        <CardAction>
          <Badge tone="warn">여유 1일</Badge>
        </CardAction>
      </CardHeader>
      <CardContent>
        <div style={{ display: 'grid', gap: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
            <span>진행률</span>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>18 / 30</span>
          </div>
          <Progress value={18} max={30} label="제품 런칭 진행률" />
        </div>
      </CardContent>
      <CardFooter>
        <Button variant="outline" size="sm">
          파급 예측 열기
        </Button>
        <Button variant="ghost" size="sm">
          작업 보기
        </Button>
      </CardFooter>
    </Card>
  ),
};

export const HeaderOnly: Story = {
  name: '머리글만',
  render: () => (
    <Card style={{ width: 400 }}>
      <CardHeader style={{ paddingBottom: 20 }}>
        <CardTitle>알림</CardTitle>
        <CardDescription>마감 하루 전과 지연이 생겼을 때 알려 드려요.</CardDescription>
        <CardAction>
          <IconButton aria-label="알림 설정">
            <Icon name="settings" />
          </IconButton>
        </CardAction>
      </CardHeader>
    </Card>
  ),
};

export const ContentOnly: Story = {
  name: '내용만',
  render: () => (
    <Card style={{ width: 400 }}>
      <CardContent>
        <Stat label="전체 완료 예상" value="11/27 (금)" meta="마감보다 하루 일찍" icon={<Icon name="calendar" size={14} />} />
      </CardContent>
    </Card>
  ),
};

export const Interactive: Story = {
  name: '누를 수 있는 카드',
  render: (args) => (
    <Card {...args} asChild interactive style={{ width: 400 }}>
      <a href="#project-launch" onClick={(e) => e.preventDefault()}>
        <CardHeader style={{ paddingBottom: 20 }}>
          <CardTitle>
            <Dot project="green" /> 고객 인터뷰
          </CardTitle>
          <CardDescription>남은 작업 4개 · 마감 12월 4일 (금)</CardDescription>
          <CardAction>
            <Icon name="chevronRight" style={{ color: 'var(--text-3)' }} />
          </CardAction>
        </CardHeader>
      </a>
    </Card>
  ),
  parameters: {
    docs: { description: { story: '`asChild`로 `<a>`나 `<button>`에 카드 모양을 입혀요. 마우스를 올리면 바탕이 옅게 바뀌고, 떠오르지 않아요.' } },
  },
};

export const Grid: Story = {
  name: '여러 장',
  render: () => (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 280px)', gap: 16 }}>
      {[
        { name: '제품 런칭', color: 'blue', left: '남은 작업 12개', badge: <Badge tone="warn">여유 1일</Badge> },
        { name: '고객 인터뷰', color: 'green', left: '남은 작업 4개', badge: <Badge tone="ok">순조</Badge> },
        { name: '채용', color: 'amber', left: '남은 작업 7개', badge: <Badge tone="danger">3일 지연</Badge> },
        { name: '사무실 이전', color: 'slate', left: '작업 없음', badge: null },
      ].map((p) => (
        <Card key={p.name}>
          <CardHeader style={{ paddingBottom: 20 }}>
            <CardTitle>
              <Dot project={p.color} /> {p.name}
            </CardTitle>
            <CardDescription>{p.left}</CardDescription>
            {p.badge && <CardAction>{p.badge}</CardAction>}
          </CardHeader>
        </Card>
      ))}
    </div>
  ),
};

export const LongText: Story = {
  name: '긴 문장',
  render: () => (
    <Card style={{ width: 320 }}>
      <CardHeader>
        <CardTitle>2026년 상반기 제품 런칭과 함께 진행할 마케팅 캠페인 준비</CardTitle>
        <CardDescription>
          영상 촬영, 랜딩 페이지, 보도 자료, 파트너 공지를 한 프로젝트에서 관리해요. 촬영 일정이 정해지면 나머지 작업의 날짜도 함께 바뀌어요.
        </CardDescription>
        <CardAction>
          <IconButton aria-label="더 보기">
            <Icon name="more" />
          </IconButton>
        </CardAction>
      </CardHeader>
      <CardContent>
        <span style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-3)' }}>마지막 수정 11월 23일 (월)</span>
      </CardContent>
    </Card>
  ),
};
