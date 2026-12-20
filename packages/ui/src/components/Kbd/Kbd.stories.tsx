import type { Meta, StoryObj } from '@storybook/react-vite';
import { Kbd, KbdGroup } from './Kbd';

const meta = {
  title: '컴포넌트/Kbd',
  component: Kbd,
  args: { children: 'N' },
  parameters: {
    docs: {
      description: {
        component:
          '키보드 키 하나. 여러 키를 함께 누르는 단축키는 `KbdGroup`으로 묶습니다. 단축키를 알려 줄 때만 쓰고, 버튼 대신 쓰거나 단축키가 없는 기능에 장식으로 붙이지 않습니다. 맥과 윈도우가 다르면 사용자 기기에 맞는 키를 보여 줍니다.',
      },
    },
  },
} satisfies Meta<typeof Kbd>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Group: Story = {
  name: 'KbdGroup',
  render: () => (
    <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
      <KbdGroup>
        <Kbd>⌘</Kbd>
        <Kbd>K</Kbd>
      </KbdGroup>
      <KbdGroup>
        <Kbd>Ctrl</Kbd>
        <Kbd>Shift</Kbd>
        <Kbd>Z</Kbd>
      </KbdGroup>
      <KbdGroup>
        <Kbd>Shift</Kbd>
        <Kbd>↓</Kbd>
      </KbdGroup>
    </div>
  ),
};

export const InSentence: Story = {
  name: '문장 안에서',
  render: () => (
    <p style={{ fontSize: 'var(--fs-base)', color: 'var(--text-2)', lineHeight: 1.6, maxWidth: 420 }}>
      작업을 고른 채 <Kbd>D</Kbd>를 누르면 하루 미루고, <Kbd>Delete</Kbd>를 누르면 휴지통으로 옮겨요. 실수했다면{' '}
      <KbdGroup>
        <Kbd>⌘</Kbd>
        <Kbd>Z</Kbd>
      </KbdGroup>
      로 되돌릴 수 있어요.
    </p>
  ),
};

export const ShortcutList: Story = {
  name: '단축키 목록',
  render: () => (
    <div style={{ width: 360, display: 'grid', fontSize: 'var(--fs-base)' }}>
      {[
        { label: '새 작업', keys: ['N'] },
        { label: '명령 팔레트', keys: ['⌘', 'K'] },
        { label: '하루 미루기', keys: ['D'] },
        { label: '여러 개 고르기', keys: ['Shift', '↓'] },
        { label: '휴지통으로', keys: ['Delete'] },
        { label: '되돌리기', keys: ['⌘', 'Z'] },
      ].map((row) => (
        <div
          key={row.label}
          style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', height: 'var(--control)', borderBottom: '1px solid var(--border)' }}
        >
          <span>{row.label}</span>
          <KbdGroup>
            {row.keys.map((k) => (
              <Kbd key={k}>{k}</Kbd>
            ))}
          </KbdGroup>
        </div>
      ))}
    </div>
  ),
};
