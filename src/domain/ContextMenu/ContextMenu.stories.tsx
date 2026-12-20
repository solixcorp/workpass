import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState, type MouseEvent } from 'react';
import { fn } from 'storybook/test';
import { Badge } from '../../components/Badge/Badge';
import { Button } from '../../components/Button/Button';
import { Dot } from '../../components/Dot/Dot';
import { Input } from '../../components/Input/Input';
import { Icon, type IconName } from '../../icons/Icon';
import { ContextMenu, type ContextMenuEntry, type ContextMenuProps } from './ContextMenu';

const idOf = (e: ContextMenuEntry) => (typeof e === 'object' && 'id' in e ? e.id : null);
const icon = (name: IconName) => <Icon name={name} size={16} />;
const effect = (tone: 'ok' | 'warn' | 'danger', text: string) => (
  <Badge tone={tone} style={{ flexShrink: 0 }}>
    {text}
  </Badge>
);

/** A small stand-in for the app's calendar, shown in place of the 미루기 submenu. */
function DatePanel({ onPick }: { onPick: (day: string) => void }) {
  const [day, setDay] = useState('2026-12-01');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, width: 232, padding: 6 }}>
      <Input type="date" value={day} onChange={(e) => setDay(e.target.value)} aria-label="미룰 날짜" autoFocus />
      <Button size="sm" onClick={() => onPick(day)}>
        이 날짜로 미루기
      </Button>
    </div>
  );
}

const pickDay = fn();

const taskEntries = (): ContextMenuEntry[] => [
  { id: 'open', label: '열기', hint: '↵', icon: icon('arrowUpRight'), run: fn() },
  { id: 'complete', label: '완료', hint: '⌘↵', icon: icon('checkCircle'), run: fn() },
  { id: 'today', label: '오늘로', hint: 'T', key: 't', icon: icon('sun'), run: fn() },
  {
    id: 'postpone',
    label: '미루기',
    key: 'p',
    icon: icon('postpone'),
    subWidth: 280,
    sub: () => [
      { id: 'day', label: '하루', hint: 'P', key: 'p', icon: icon('postpone'), aside: effect('ok', '영향 없음'), run: fn() },
      { id: 'two', label: '이틀', icon: icon('postpone'), aside: effect('warn', '2개 밀림'), run: fn() },
      { id: 'week', label: '일주일', icon: icon('postpone'), aside: effect('danger', '충돌 1'), run: fn() },
      { id: 'monday', label: '다음 주 월요일', icon: icon('calendar'), aside: effect('warn', '3개 밀림'), run: fn() },
      'sep',
      {
        id: 'pick',
        label: '날짜 선택…',
        icon: icon('calendar'),
        panel: (close) => (
          <DatePanel
            onPick={(day) => {
              close();
              pickDay(day);
            }}
          />
        ),
      },
    ],
  },
  {
    id: 'priority',
    label: '우선순위',
    icon: icon('flag'),
    subWidth: 200,
    sub: () =>
      (
        [
          ['높음', 'danger'],
          ['보통', 'warn'],
          ['낮음', 'info'],
          ['없음', 'muted'],
        ] as const
      ).map(([label, tone], i) => ({
        id: `priority-${i}`,
        label,
        hint: String(i + 1),
        key: String(i + 1),
        icon: <Dot tone={tone} style={{ margin: '0 4px' }} />,
        checked: i === 1,
        run: fn(),
      })),
  },
  {
    id: 'project',
    label: '프로젝트로 옮기기',
    icon: icon('folder'),
    subWidth: 248,
    sub: () => [
      { id: 'inbox', label: '인박스', icon: icon('inbox'), checked: false, run: fn() },
      'sep',
      ...(
        [
          ['launch', '제품 런칭', 'blue'],
          ['research', '리서치', 'green'],
          ['ops', '운영', 'amber'],
          ['brand', '브랜드 가이드 개편', 'pink'],
        ] as const
      ).map(([id, label, color]) => ({
        id: `project-${id}`,
        label,
        icon: <Dot project={color} style={{ margin: '0 4px' }} />,
        checked: id === 'launch',
        run: fn(),
      })),
    ],
  },
  'sep',
  { id: 'rename', label: '제목 바꾸기', hint: 'E', key: 'e', icon: icon('squarePen'), run: fn() },
  { id: 'duplicate', label: '복제', hint: '⌘D', icon: icon('copy'), run: fn() },
  { id: 'copy', label: '텍스트로 복사', hint: '⌘C', icon: icon('fileText'), run: fn() },
  { id: 'link', label: '링크 복사', icon: icon('link'), run: fn() },
  'sep',
  { id: 'trash', label: '휴지통으로 옮기기', hint: '⌫', icon: icon('trash'), danger: true, run: fn() },
];

/** Opens at (x, y) at first; right-click the area to open it again at the pointer. */
function Demo(args: ContextMenuProps) {
  const [at, setAt] = useState<{ x: number; y: number } | null>({ x: args.x ?? 0, y: args.y ?? 0 });
  const [n, setN] = useState(0);
  const open = (e: MouseEvent) => {
    // A right-click inside the menu (it bubbles here through the portal) is already handled.
    if (e.defaultPrevented) return;
    e.preventDefault();
    setAt({ x: e.clientX, y: e.clientY });
    setN((k) => k + 1);
  };
  return (
    <div
      onContextMenu={open}
      style={{
        height: '100vh',
        padding: 24,
        fontSize: 'var(--fs-sm)',
        color: 'var(--text-3)',
      }}
    >
      아무 곳이나 우클릭하면 그 자리에 메뉴가 열려요.
      {at && (
        <ContextMenu
          key={n}
          {...args}
          x={at.x}
          y={at.y}
          onClose={() => {
            args.onClose();
            setAt(null);
          }}
        />
      )}
    </div>
  );
}

const meta = {
  title: '작업 화면/ContextMenu',
  component: ContextMenu,
  args: { x: 120, y: 64, label: '“디자인 시안” 메뉴', entries: taskEntries(), onClose: fn() },
  render: (args) => <Demo {...args} />,
  parameters: {
    layout: 'fullscreen',
    // The menu is fixed to the window and closes on scroll, so in the docs page each story gets its own frame.
    docs: {
      story: { inline: false, height: '520px' },
      description: {
        component:
          '우클릭한 자리에 여는 메뉴입니다. 하위 메뉴 한 단계와, 하위 메뉴를 패널(달력 같은)로 바꾸는 `panel`을 지원합니다. ↑↓ Home End로 움직이고 →로 하위 메뉴를 열고 ←로 닫으며, Enter나 Space로 실행, Esc나 Tab으로 닫습니다. 글자 키는 그 단축키(`key`)나 그 글자로 시작하는 항목으로 갑니다. 열려 있는 동안 키를 먼저 받아 목록의 단축키가 뒤에서 동작하지 않게 하고, 바깥을 눌러 닫을 때는 `markDismissPress`로 표시해 그 아래 목록이 선택을 풀지 않게 합니다. 버튼(⋯ 더 보기, 정렬)에서 여는 메뉴는 같은 항목을 그대로 받는 `DropdownMenu`를 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof ContextMenu>;

export default meta;
type Story = StoryObj<typeof meta>;

export const TaskMenu: Story = {
  name: '작업 메뉴',
};

export const Many: Story = {
  name: '여러 개 고른 작업',
  args: {
    label: '작업 3개 메뉴',
    // One task's own items (열기, 제목 바꾸기, 링크 복사) drop out when several are picked.
    entries: [{ title: '작업 3개' }, ...taskEntries().filter((e) => !['open', 'rename', 'link'].includes(idOf(e) ?? ''))],
  },
};

export const ReadOnly: Story = {
  name: '보기 전용',
  args: {
    entries: [
      { title: '보기 전용 작업' },
      { id: 'open', label: '열기', hint: '↵', icon: icon('arrowUpRight'), run: fn() },
      { id: 'complete', label: '완료', hint: '⌘↵', icon: icon('checkCircle'), disabled: true },
      { id: 'today', label: '오늘로', hint: 'T', key: 't', icon: icon('sun'), disabled: true },
      { id: 'priority', label: '우선순위', icon: icon('flag'), disabled: true, sub: () => [] },
      'sep',
      { id: 'copy', label: '텍스트로 복사', hint: '⌘C', icon: icon('fileText'), run: fn() },
      { id: 'link', label: '링크 복사', icon: icon('link'), run: fn() },
      'sep',
      { id: 'trash', label: '휴지통으로 옮기기', hint: '⌫', icon: icon('trash'), danger: true, disabled: true },
    ],
  },
};

export const Trash: Story = {
  name: '휴지통',
  args: {
    label: '휴지통 작업 2개 메뉴',
    width: 220,
    entries: [
      { title: '작업 2개' },
      { id: 'restore', label: '되살리기', hint: '↵', icon: icon('undo'), run: fn() },
      'sep',
      { id: 'purge', label: '영구 삭제', hint: '⌫', icon: icon('trash'), danger: true, run: fn() },
    ],
  },
};

export const NearEdge: Story = {
  name: '창 가장자리 (반대쪽으로 열림)',
  // Opened at the bottom-right corner, it flips to the left of and above the pointer.
  render: (args) => <Demo {...args} x={window.innerWidth - 24} y={window.innerHeight - 24} />,
};
