import type { Meta, StoryObj } from '@storybook/react-vite';
import { useRef, useState } from 'react';
import { fn } from 'storybook/test';
import { MenuItem, MenuLabel } from '../../components/Menu/Menu';
import { Popover } from '../../components/Popover/Popover';
import { Icon } from '../../icons/Icon';
import { SelectionBar, SelectionBarButton, SelectionBarDock } from './SelectionBar';

const meta = {
  title: '작업 화면/SelectionBar',
  component: SelectionBar,
  args: { variant: 'floating', count: 3, label: '고른 작업', onClear: fn(), children: null },
  argTypes: {
    variant: { control: 'inline-radio', options: ['floating', 'inline'] },
  },
  parameters: {
    docs: {
      description: {
        component:
          '작업을 여러 개 골랐을 때 한꺼번에 할 수 있는 일을 모은 막대입니다. 개수, 동작 버튼(`SelectionBarButton`), 선택 해제(Esc)로 이루어집니다. 목록 화면에서는 `SelectionBarDock`이 화면 아래에 띄우고(`floating`), 타임라인처럼 패널 안에서는 아랫줄에 붙입니다(`inline`). 버튼 툴팁이 단축키를 알려 주므로 좁은 열에서는 아이콘만 남습니다. 하나만 고른 작업의 동작은 이 막대가 아니라 행 메뉴(`ContextMenu`)에 두세요.',
      },
    },
  },
} satisfies Meta<typeof SelectionBar>;

export default meta;
type Story = StoryObj<typeof meta>;

/** The app's six actions; `onClick`s are Storybook actions. */
function TaskActions({ some = false }: { some?: boolean }) {
  const [menu, setMenu] = useState<'priority' | null>(null);
  const priorityBtn = useRef<HTMLButtonElement>(null);
  const choose = fn();
  return (
    <>
      <SelectionBarButton icon="check" label="완료" kbd="⌘↵" note={some ? '열린 작업 2개만' : null} onClick={fn()} />
      <SelectionBarButton icon="sun" label="오늘로" kbd="T" onClick={fn()} />
      <SelectionBarButton icon="postpone" label="하루 미루기" kbd="P" note={some ? '날짜가 있는 2개만' : null} onClick={fn()} />
      <SelectionBarButton icon="folder" label="프로젝트" name="프로젝트로 옮기기" open={false} onClick={fn()} />
      <SelectionBarButton
        ref={priorityBtn}
        icon="flag"
        label="우선순위"
        name="우선순위 바꾸기"
        kbd="1~4"
        open={menu === 'priority'}
        onClick={() => setMenu((m) => (m ? null : 'priority'))}
      />
      <SelectionBarButton icon="trash" label="삭제" name="휴지통으로 옮기기" kbd="⌫" danger onClick={fn()} />
      <Popover anchor={priorityBtn} open={menu === 'priority'} onClose={() => setMenu(null)} width={200}>
        <div role="menu" aria-label="우선순위 바꾸기">
          <MenuLabel>우선순위</MenuLabel>
          {['높음', '보통', '낮음', '없음'].map((p, i) => (
            <MenuItem
              key={p}
              role="menuitem"
              selected={i === 1}
              onClick={() => {
                choose(p);
                setMenu(null);
              }}
            >
              <Icon name="flag" size={16} />
              <span style={{ flex: 1 }}>{p}</span>
              {i === 1 && <Icon name="check" size={15} />}
            </MenuItem>
          ))}
        </div>
      </Popover>
    </>
  );
}

export const Floating: Story = {
  name: '떠 있는 막대',
  args: { full: true },
  render: (args) => (
    <SelectionBar {...args}>
      <TaskActions />
    </SelectionBar>
  ),
};

export const Inline: Story = {
  name: '패널 안 (inline)',
  args: { variant: 'inline', count: 2, full: true },
  render: (args) => (
    <div style={{ width: 760, border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', overflow: 'hidden' }}>
      <div style={{ height: 120, padding: 'var(--inset)', fontSize: 'var(--fs-sm)', color: 'var(--text-3)' }}>타임라인</div>
      <SelectionBar {...args}>
        <TaskActions />
      </SelectionBar>
    </div>
  ),
};

export const DisabledAndNotes: Story = {
  name: '일부만 · 꺼진 동작',
  args: { count: 4, full: true },
  render: (args) => (
    <SelectionBar {...args}>
      <SelectionBarButton icon="check" label="완료" kbd="⌘↵" note="열린 작업 2개만" onClick={fn()} />
      <SelectionBarButton icon="sun" label="오늘로" kbd="T" note="열린 작업 2개만" onClick={fn()} />
      <SelectionBarButton icon="postpone" label="하루 미루기" kbd="P" disabled note="날짜가 있는 작업이 없어요" onClick={fn()} />
      <SelectionBarButton icon="trash" label="삭제" name="휴지통으로 옮기기" kbd="⌫" danger onClick={fn()} />
    </SelectionBar>
  ),
};

export const Trash: Story = {
  name: '휴지통 (두 가지 동작)',
  args: { count: 12, label: '고른 휴지통 작업' },
  render: (args) => (
    <SelectionBar {...args}>
      <SelectionBarButton icon="undo" label="되살리기" kbd="↵" onClick={fn()} />
      <SelectionBarButton icon="trash" label="영구 삭제" kbd="⌫" danger onClick={fn()} />
    </SelectionBar>
  ),
};

export const Narrow: Story = {
  name: '좁은 열 (아이콘만)',
  args: { full: true, count: 18 },
  render: (args) => (
    <div style={{ width: 420, containerType: 'inline-size', display: 'flex', justifyContent: 'center' }}>
      <SelectionBar {...args}>
        <TaskActions some />
      </SelectionBar>
    </div>
  ),
};

export const Docked: Story = {
  name: '목록 위에 고정 (SelectionBarDock)',
  args: { full: true },
  // The dock is fixed to the window, so in the docs page it gets its own frame.
  parameters: { layout: 'fullscreen', docs: { story: { inline: false, height: '360px' } } },
  render: (args) => (
    <div style={{ maxWidth: 760, margin: '0 auto', padding: '32px 16px 0' }}>
      {['디자인 시안', '제품 런칭 발표 자료', '베타 사용자 인터뷰', '결제 화면 문구 검토', '출시 공지 초안', '주간 회의록 공유'].map((t, i) => (
        <div
          key={t}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            minHeight: 40,
            padding: '0 8px',
            borderRadius: 'var(--radius)',
            background: i < 3 ? 'var(--surface-3)' : undefined,
            fontSize: 'var(--fs-base)',
          }}
        >
          <Icon name="circle" size={18} style={{ color: 'var(--text-3)' }} />
          {t}
        </div>
      ))}
      <SelectionBarDock>
        <SelectionBar {...args}>
          <TaskActions />
        </SelectionBar>
      </SelectionBarDock>
    </div>
  ),
};
