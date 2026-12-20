import type { Meta, StoryObj } from '@storybook/react-vite';
import { Badge } from '../Badge/Badge';
import { Dot } from '../Dot/Dot';
import { Truncate } from './Text';

const LONG = '런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 화면의 문구와 순서를 다시 정리하기';

const meta = {
  title: '컴포넌트/Text',
  component: Truncate,
  args: { children: LONG, title: LONG },
  render: (args) => (
    <div style={{ width: 240, fontSize: 'var(--fs-base)' }}>
      <Truncate {...args} style={{ display: 'block' }} />
    </div>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '`Truncate`: 한 줄에 넘치는 글자를 말줄임표로 자릅니다. `min-width: 0`이라 flex 행 안에서 옆 요소(날짜, 배지)에 자리를 내주며 줄어듭니다. 잘린 내용을 알 수 있도록 `title`이나 상세 화면을 함께 둡니다. 여러 줄 본문이나 꼭 다 읽어야 하는 문장(오류, 경고)에는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Truncate>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const InRow: Story = {
  name: 'flex 행 안에서',
  render: () => (
    <div style={{ display: 'grid', gap: 4, width: 380, fontSize: 'var(--fs-base)' }}>
      {[LONG, '디자인 시안'].map((t) => (
        <div
          key={t}
          style={{ display: 'flex', alignItems: 'center', gap: 10, height: 'var(--control)', padding: '0 12px', border: '1px solid var(--border)', borderRadius: 'var(--radius)' }}
        >
          <Dot project="blue" />
          <Truncate title={t} style={{ flex: 1 }}>
            {t}
          </Truncate>
          <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)', whiteSpace: 'nowrap' }}>11월 28일 (토)</span>
          <Badge tone="warn">여유 없음</Badge>
        </div>
      ))}
    </div>
  ),
  parameters: {
    docs: { description: { story: '제목만 줄어들고 날짜와 배지는 그대로 남아요.' } },
  },
};

export const Short: Story = {
  name: '넘치지 않을 때',
  args: { children: '디자인 시안', title: undefined },
};
