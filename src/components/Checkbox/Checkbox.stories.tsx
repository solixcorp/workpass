import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Checkbox, type CheckboxPriority, type CheckboxStatus } from './Checkbox';

const meta = {
  title: '컴포넌트/Checkbox',
  component: Checkbox,
  args: { status: 'todo', priority: 0, onToggle: fn() },
  argTypes: {
    status: { control: 'inline-radio', options: ['todo', 'doing', 'done', 'canceled'] },
    priority: { control: 'inline-radio', options: [0, 1, 2, 3] },
    size: { control: { type: 'range', min: 14, max: 32, step: 2 } },
  },
  parameters: {
    docs: {
      description: {
        component:
          '작업 상태를 나타내는 둥근 체크박스. 테두리 색이 우선순위(높음 빨강 · 보통 주황 · 낮음 파랑)를, 반쯤 찬 원이 진행 중을, 채워진 원이 완료를 뜻합니다. 클릭은 행까지 전달되지 않습니다. 작업이 아닌 일반 설정의 켜고 끄기에는 쓰지 말고 `Switch`를 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof Checkbox>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

const row = { display: 'flex', gap: 16, alignItems: 'center' } as const;
const label = { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-3)' } as const;

export const Statuses: Story = {
  name: '상태',
  render: (args) => (
    <div style={row}>
      {(
        [
          ['todo', '할 일'],
          ['doing', '진행 중'],
          ['done', '완료'],
          ['canceled', '취소'],
        ] as [CheckboxStatus, string][]
      ).map(([status, name]) => (
        <span key={status} style={label}>
          <Checkbox {...args} status={status} />
          {name}
        </span>
      ))}
    </div>
  ),
};

export const Priorities: Story = {
  name: '우선순위',
  render: (args) => (
    <div style={{ display: 'grid', gap: 12 }}>
      {(['todo', 'doing'] as CheckboxStatus[]).map((status) => (
        <div key={status} style={row}>
          {(
            [
              [0, '없음'],
              [1, '낮음'],
              [2, '보통'],
              [3, '높음'],
            ] as [CheckboxPriority, string][]
          ).map(([priority, name]) => (
            <span key={priority} style={label}>
              <Checkbox {...args} status={status} priority={priority} />
              {name}
            </span>
          ))}
        </div>
      ))}
    </div>
  ),
};

export const ReadOnly: Story = {
  name: '보기 전용',
  args: { disabled: true },
  render: (args) => (
    <div style={row}>
      <Checkbox {...args} />
      <Checkbox {...args} priority={3} />
      <Checkbox {...args} status="done" />
    </div>
  ),
};

export const Large: Story = {
  name: '작업 패널 크기 (22px)',
  args: { size: 22, priority: 2 },
};

export const Completing: Story = {
  name: '완료 애니메이션',
  parameters: { docs: { description: { story: '눌러서 완료하면 잉크가 가장자리에서 가운데로 차오르고, 이어서 체크가 한 번 그려집니다. 튀거나 반복되지 않습니다.' } } },
  render: function Render(args) {
    const [status, setStatus] = useState<CheckboxStatus>('todo');
    return (
      <Checkbox
        {...args}
        status={status}
        animate={status === 'done'}
        onToggle={() => {
          args.onToggle?.();
          setStatus((s) => (s === 'done' ? 'todo' : 'done'));
        }}
      />
    );
  },
};
