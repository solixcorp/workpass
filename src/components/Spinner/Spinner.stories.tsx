import type { Meta, StoryObj } from '@storybook/react-vite';
import { Button } from '../Button/Button';
import { Spinner } from './Spinner';

const meta = {
  title: '컴포넌트/Spinner',
  component: Spinner,
  args: { label: '불러오는 중' },
  parameters: {
    docs: {
      description: {
        component:
          '16px 고리. 무언가를 실제로 불러오거나 저장하는 동안에만 도는, 라이브러리의 유일한 반복 움직임입니다. 색은 둘레 글자색(`currentColor`)을 따르고, `label`이 화면 읽기 프로그램에 읽힙니다. 끝을 알 수 있으면 Progress를, 자리를 잡아야 하는 목록·카드에는 Skeleton을 씁니다. 장식으로 계속 돌려 두지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Spinner>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const InButton: Story = {
  name: '버튼 안에서',
  parameters: {
    docs: { description: { story: '옆 글자가 이미 상태를 말하면 `aria-hidden`을 줘서 같은 말을 두 번 읽지 않게 합니다.' } },
  },
  render: () => (
    <div style={{ display: 'flex', gap: 8 }}>
      <Button variant="primary" disabled>
        <Spinner aria-hidden /> 저장 중
      </Button>
      <Button variant="outline" disabled>
        <Spinner aria-hidden /> 내보내는 중
      </Button>
    </div>
  ),
};

export const Muted: Story = {
  name: '흐린 글자 옆에서',
  render: () => (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 'var(--fs-sm)', color: 'var(--text-3)' }}>
      <Spinner aria-hidden /> 동기화 중
    </span>
  ),
};

export const Centered: Story = {
  name: '빈 영역 가운데',
  render: () => (
    <div
      style={{
        width: 360,
        height: 160,
        display: 'grid',
        placeItems: 'center',
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius-lg)',
        color: 'var(--text-3)',
      }}
    >
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 'var(--fs-sm)' }}>
        <Spinner aria-hidden /> 파급 예측을 계산하고 있어요
      </span>
    </div>
  ),
};
