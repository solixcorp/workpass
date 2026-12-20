import type { Meta, StoryObj } from '@storybook/react-vite';
import { Icon } from '../../icons/Icon';
import { Badge } from '../Badge/Badge';
import { Stat } from './Stat';

const tile = { padding: 'var(--inset)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)' } as const;

const meta = {
  title: '컴포넌트/Stat',
  component: Stat,
  args: {
    label: '오늘 남은 작업',
    value: '5',
    meta: '어제보다 2개 적어요',
    icon: <Icon name="listChecks" size={14} />,
  },
  argTypes: {
    icon: { control: false },
  },
  render: (args) => (
    <div style={{ width: 200 }}>
      <Stat {...args} />
    </div>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '이름표(13px)와 숫자(24px, 고정폭 숫자), 아래 메타 한 줄. 홈의 요약 타일처럼 한눈에 비교할 숫자 몇 개에 씁니다. 숫자는 올라가는 애니메이션 없이 바로 보여 줍니다. 테두리는 없으니 타일로 쓰려면 바깥에 둡니다. 숫자 하나에 긴 설명이 붙으면 Card를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Stat>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const WithoutMeta: Story = { name: '메타 없이', args: { meta: undefined, icon: undefined } };

export const Summary: Story = {
  name: '요약 타일',
  render: () => (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 180px)', gap: 12 }}>
      <Stat style={tile} label="오늘 남은 작업" value="5" meta="예상 6시간" icon={<Icon name="listChecks" size={14} />} />
      <Stat
        style={tile}
        label="마감 지남"
        value={<span style={{ color: 'var(--danger-text)' }}>2</span>}
        meta="가장 오래된 것 3일"
        icon={<Icon name="alertCircle" size={14} />}
      />
      <Stat style={tile} label="이번 주 완료" value="18" meta="지난주 14" icon={<Icon name="checkCircle" size={14} />} />
      <Stat style={tile} label="전체 완료 예상" value="11/27 (금)" meta="마감보다 하루 일찍" icon={<Icon name="calendar" size={14} />} />
    </div>
  ),
  parameters: {
    docs: { description: { story: '나쁜 소식만 의미 색을 씁니다. 나머지 숫자는 잉크색 그대로 둡니다.' } },
  },
};

export const WithBadge: Story = {
  name: '배지와 함께',
  args: {
    label: '런칭일에 끝낼 확률',
    value: (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        85% <Badge tone="ok">순조</Badge>
      </span>
    ),
    meta: 'P85 기준 11월 27일 (금)',
    icon: <Icon name="target" size={14} />,
  },
};

export const LongText: Story = {
  name: '긴 이름표',
  args: {
    label: '이번 달 기록한 시간 중 예상보다 오래 걸린 작업',
    value: '7',
    meta: '대부분 "제품 런칭" 프로젝트의 디자인 작업이에요',
  },
};
