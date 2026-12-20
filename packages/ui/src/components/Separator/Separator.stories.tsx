import type { Meta, StoryObj } from '@storybook/react-vite';
import { Separator } from './Separator';

const meta = {
  title: '컴포넌트/Separator',
  component: Separator,
  args: { orientation: 'horizontal' },
  argTypes: {
    orientation: { control: 'inline-radio', options: ['horizontal', 'vertical'] },
  },
  render: (args) =>
    args.orientation === 'vertical' ? (
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
        <span>제품 런칭</span>
        <Separator {...args} />
        <span>11월 28일 (토)</span>
      </div>
    ) : (
      <div style={{ width: 320, display: 'grid', gap: 12, fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
        <span>오늘 할 일 5개</span>
        <Separator {...args} />
        <span>예정 12개</span>
      </div>
    ),
  parameters: {
    docs: {
      description: {
        component:
          '1px 테두리선. 가로로는 묶음 사이를, 세로(16px)로는 한 줄 안의 메타 정보 사이를 나눕니다. 그림자나 굵은 선으로 나누지 않습니다. 여백만으로 충분히 나뉘면 쓰지 않고, 메뉴 안에서는 MenuSeparator를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Separator>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Horizontal: Story = { name: '가로' };

export const Vertical: Story = { name: '세로', args: { orientation: 'vertical' } };

export const InToolbar: Story = {
  name: '도구 막대 안에서',
  render: () => (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12, fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
      <span>3개 고름</span>
      <Separator orientation="vertical" />
      <span>하루 미루기</span>
      <span>날짜 바꾸기</span>
      <Separator orientation="vertical" />
      <span style={{ color: 'var(--danger-text)' }}>휴지통으로</span>
    </div>
  ),
};
