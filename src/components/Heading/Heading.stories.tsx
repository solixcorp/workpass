import type { Meta, StoryObj } from '@storybook/react-vite';
import { Heading } from './Heading';

const meta = {
  title: '컴포넌트/Heading',
  component: Heading,
  args: { children: '지금 밀리고 있는 일정', size: 'page' },
  argTypes: {
    size: { control: 'inline-radio', options: ['page', 'section'] },
  },
  parameters: {
    docs: {
      description: {
        component:
          '화면 안의 구역 제목. `page`(20px/600)는 한 화면의 큰 구역("지연 파급", "급한 업무"), `section`(15px/600)은 카드나 블록 제목입니다. 같은 깊이의 제목은 화면이 달라도 같은 크기를 씁니다. 기본은 `<h2>`이고 다른 단계가 필요하면 `asChild`로 바꿉니다. 화면 맨 위의 페이지 제목에는 쓰지 않습니다(작업 화면의 PageHeader를 씁니다).',
      },
    },
  },
} satisfies Meta<typeof Heading>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Page: Story = { name: 'page' };

export const Section: Story = { name: 'section', args: { size: 'section', children: '이번 주 완료' } };

export const Hierarchy: Story = {
  name: '위계',
  render: () => (
    <div style={{ width: 480, display: 'grid', gap: 16 }}>
      <Heading>급한 업무</Heading>
      <p style={{ color: 'var(--text-2)', fontSize: 'var(--fs-base)', lineHeight: 1.6 }}>
        오늘과 내일 마감인 작업, 그리고 이미 마감을 넘긴 작업이에요.
      </p>
      <Heading size="section">제품 런칭</Heading>
      <p style={{ color: 'var(--text-2)', fontSize: 'var(--fs-sm)', lineHeight: 1.55 }}>디자인 시안 · QA 체크리스트 · 런칭 공지 초안</p>
    </div>
  ),
};

export const AsChild: Story = {
  name: '다른 단계로 (asChild)',
  render: () => (
    <Heading asChild size="section">
      <h3>알림</h3>
    </Heading>
  ),
};

export const LongText: Story = {
  name: '긴 제목',
  render: () => (
    <div style={{ width: 320 }}>
      <Heading>11월 마지막 주에 끝내야 하는 제품 런칭 관련 작업과 그 뒤에 이어지는 일정</Heading>
    </div>
  ),
};
