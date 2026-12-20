import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Button } from '../../components/Button/Button';
import { Toast, ToastStack, type ToastTone } from './Toast';

const meta = {
  title: '작업 화면/Toast',
  component: Toast,
  args: { message: '작업 3개를 휴지통으로 옮겼어요', onDismiss: fn() },
  argTypes: {
    tone: { control: 'inline-radio', options: ['default', 'success', 'error'] },
  },
  decorators: [
    (Story) => (
      <div style={{ width: 400, maxWidth: 'calc(100vw - 32px)' }}>
        <Story />
      </div>
    ),
  ],
  parameters: {
    docs: {
      description: {
        component:
          '방금 일어난 일을 한 문장으로 알리는 알림입니다. 되돌릴 수 있는 일에는 `action`으로 `되돌리기`를 붙이고, 누르면 동작한 뒤 닫힙니다. 화면 아래 가운데의 `ToastStack` 안에 넣으며, 선택 막대(`SelectionBarDock`)가 떠 있으면 그 위로 올라갑니다. 사용자가 꼭 읽고 결정해야 하는 내용(삭제 확인 같은)에는 쓰지 말고 `ConfirmModal`을 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof Toast>;

export default meta;
type Story = StoryObj<typeof meta>;

export const WithUndo: Story = {
  name: '되돌리기',
  args: { action: { label: '되돌리기', onClick: fn() } },
};

export const Tones: Story = {
  name: '톤',
  render: (args) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Toast {...args} tone="default" message="‘디자인 시안’을 내일로 미뤘어요" action={{ label: '되돌리기', onClick: fn() }} />
      <Toast {...args} tone="success" message="링크를 복사했어요" />
      <Toast {...args} tone="error" message="저장하지 못했어요. 연결을 확인하고 다시 시도해 주세요." />
    </div>
  ),
};

export const TwoActions: Story = {
  name: '두 가지 동작',
  args: {
    message: '작업 2개를 ‘제품 런칭’으로 옮겼어요',
    secondary: { label: '보기', onClick: fn() },
    action: { label: '되돌리기', onClick: fn() },
  },
};

export const LongMessage: Story = {
  name: '긴 문장',
  args: {
    tone: 'error',
    message: '‘2026년 하반기 고객 경험 개선 프로젝트 온보딩 흐름 전면 재설계’ 작업을 옮기지 못했어요. 이 프로젝트를 고칠 권한이 없어요.',
  },
};

export const NoClose: Story = {
  name: '닫기 없음',
  args: { onDismiss: undefined, message: '오프라인이에요. 연결되면 바뀐 내용을 보낼게요.' },
};

const SAMPLES: { message: string; tone: ToastTone; undo?: boolean }[] = [
  { message: '‘디자인 시안’을 완료했어요', tone: 'default', undo: true },
  { message: '작업 4개를 오늘로 옮겼어요', tone: 'default', undo: true },
  { message: '텍스트로 복사했어요', tone: 'success' },
  { message: '휴지통을 비우지 못했어요', tone: 'error' },
];

export const Stack: Story = {
  name: '쌓인 토스트 (ToastStack)',
  // The stack is fixed to the window, so in the docs page it gets its own frame.
  parameters: { layout: 'fullscreen', docs: { story: { inline: false, height: '420px' } } },
  decorators: [
    (Story) => (
      <div style={{ minHeight: 420 }}>
        <Story />
      </div>
    ),
  ],
  render: function StackStory() {
    const [items, setItems] = useState(() => SAMPLES.slice(0, 2).map((t, i) => ({ ...t, id: i })));
    const [seq, setSeq] = useState(2);
    const push = () => {
      const next = SAMPLES[seq % SAMPLES.length]!;
      setItems((list) => [...list.slice(-3), { ...next, id: seq }]);
      setSeq(seq + 1);
    };
    const close = (id: number) => setItems((list) => list.filter((t) => t.id !== id));
    return (
      <div style={{ padding: 24 }}>
        <Button variant="outline" size="sm" onClick={push}>
          토스트 띄우기
        </Button>
        <ToastStack>
          {items.map((t) => (
            <Toast
              key={t.id}
              message={t.message}
              tone={t.tone}
              action={t.undo ? { label: '되돌리기', onClick: fn() } : undefined}
              onDismiss={() => close(t.id)}
            />
          ))}
        </ToastStack>
      </div>
    );
  },
};
