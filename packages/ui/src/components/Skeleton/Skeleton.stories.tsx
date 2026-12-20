import type { Meta, StoryObj } from '@storybook/react-vite';
import { Skeleton } from './Skeleton';

const meta = {
  title: '컴포넌트/Skeleton',
  component: Skeleton,
  args: { width: 240, height: 16 },
  parameters: {
    docs: {
      description: {
        component:
          '내용이 오는 동안 그 자리를 비슷한 크기로 잡아 두는 회색 블록. 깜빡이지 않습니다: 하우스 룰에서 되풀이되는 움직임은 Spinner 하나뿐이에요. 불러온 뒤 화면이 덜컹이지 않도록 실제 행 높이와 글자 폭을 흉내 냅니다. 300ms 안에 끝나는 짧은 대기나 버튼 안의 기다림에는 Spinner를 쓰고, 빈 목록을 나타내는 데는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Skeleton>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const TaskRows: Story = {
  name: '작업 목록 불러오는 중',
  render: () => (
    <div style={{ width: 440, display: 'grid' }} aria-busy="true" aria-label="작업 불러오는 중">
      {[220, 300, 180, 260].map((w, i) => (
        <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, height: 'var(--control)', padding: '0 12px' }}>
          <Skeleton width={16} height={16} style={{ borderRadius: 'var(--radius-full)' }} />
          <Skeleton width={w} height={14} />
          <Skeleton width={56} height={12} style={{ marginLeft: 'auto' }} />
        </div>
      ))}
    </div>
  ),
};

export const Card: Story = {
  name: '카드 불러오는 중',
  render: () => (
    <div
      style={{ width: 320, display: 'grid', gap: 12, padding: 'var(--inset-lg)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)' }}
      aria-busy="true"
    >
      <Skeleton width={140} height={18} />
      <Skeleton width="100%" height={12} />
      <Skeleton width="70%" height={12} />
      <Skeleton width="100%" height={4} style={{ marginTop: 8, borderRadius: 'var(--radius-full)' }} />
    </div>
  ),
};

export const Person: Story = {
  name: '사람',
  render: () => (
    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
      <Skeleton width={32} height={32} style={{ borderRadius: 'var(--radius-full)' }} />
      <div style={{ display: 'grid', gap: 6 }}>
        <Skeleton width={96} height={14} />
        <Skeleton width={160} height={12} />
      </div>
    </div>
  ),
};
