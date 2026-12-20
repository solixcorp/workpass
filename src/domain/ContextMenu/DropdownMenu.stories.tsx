import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Badge } from '../../components/Badge/Badge';
import { Button, IconButton } from '../../components/Button/Button';
import { Dot } from '../../components/Dot/Dot';
import { Icon, type IconName } from '../../icons/Icon';
import { PageHeader } from '../Page/Page';
import type { ContextMenuEntry } from './ContextMenu';
import { DropdownMenu } from './DropdownMenu';

const icon = (name: IconName) => <Icon name={name} size={16} />;
const effect = (tone: 'ok' | 'warn', text: string) => (
  <Badge tone={tone} style={{ flexShrink: 0 }}>
    {text}
  </Badge>
);

/** The same entries a task's right-click menu has (see ContextMenu), shortened. */
const taskEntries: ContextMenuEntry[] = [
  { id: 'open', label: '열기', hint: '↵', icon: icon('arrowUpRight'), run: fn() },
  { id: 'complete', label: '완료', hint: '⌘↵', icon: icon('checkCircle'), run: fn() },
  { id: 'today', label: '오늘로', hint: 'T', key: 't', icon: icon('sun'), run: fn() },
  {
    id: 'postpone',
    label: '미루기',
    key: 'p',
    icon: icon('postpone'),
    subWidth: 260,
    sub: () => [
      { id: 'day', label: '하루', hint: 'P', key: 'p', icon: icon('postpone'), aside: effect('ok', '영향 없음'), run: fn() },
      { id: 'week', label: '일주일', icon: icon('postpone'), aside: effect('warn', '2개 밀림'), run: fn() },
      { id: 'monday', label: '다음 주 월요일', icon: icon('calendar'), aside: effect('warn', '3개 밀림'), run: fn() },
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
  'sep',
  { id: 'rename', label: '제목 바꾸기', hint: 'E', key: 'e', icon: icon('squarePen'), run: fn() },
  { id: 'duplicate', label: '복제', hint: '⌘D', icon: icon('copy'), run: fn() },
  { id: 'link', label: '링크 복사', icon: icon('link'), run: fn() },
  'sep',
  { id: 'trash', label: '휴지통으로 옮기기', hint: '⌫', icon: icon('trash'), danger: true, run: fn() },
];

const meta = {
  title: '작업 화면/DropdownMenu',
  component: DropdownMenu,
  args: {
    label: '“디자인 시안” 메뉴',
    entries: taskEntries,
    align: 'start',
    onOpenChange: fn(),
    children: (
      <IconButton aria-label="“디자인 시안” 더 보기">
        <Icon name="more" />
      </IconButton>
    ),
  },
  argTypes: {
    align: { control: 'inline-radio', options: ['start', 'end'] },
    children: { control: false },
    entries: { control: false },
  },
  parameters: {
    layout: 'padded',
    // The menu is fixed to the window and closes on scroll, so in the docs page each story gets its own frame.
    docs: {
      story: { inline: false, height: '480px' },
      description: {
        component:
          '버튼에 붙은 메뉴입니다. 작업의 ⋯ 더 보기, 정렬·보기 옵션처럼 버튼을 눌러 고르는 곳에 씁니다. 버튼 하나를 자식으로 받고 `aria-haspopup`, `aria-expanded`, `aria-controls`를 붙여 줍니다. 항목과 키, 하위 메뉴는 ContextMenu와 같아서, 작업의 ⋯ 버튼은 우클릭 메뉴의 `entries`를 그대로 넘기면 됩니다. Enter, Space, ↓로 열면 첫 항목에, ↑로 열면 마지막 항목에 포커스가 가고, Esc나 Tab, 항목을 고르면 닫히며 포커스가 버튼으로 돌아옵니다. 메뉴가 아닌 내용(달력, 입력 칸)을 띄우려면 Popover를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof DropdownMenu>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  name: '작업 더 보기',
};

const SORTS = [
  { id: 'due', label: '마감일' },
  { id: 'priority', label: '우선순위' },
  { id: 'created', label: '만든 날짜' },
  { id: 'title', label: '제목' },
];

export const Sort: Story = {
  name: '하나 고르기',
  render: function Render(args) {
    const [sort, setSort] = useState('due');
    const current = SORTS.find((s) => s.id === sort)!;
    return (
      <DropdownMenu
        {...args}
        label="정렬"
        width={200}
        entries={[
          { title: '정렬 기준' },
          ...SORTS.map((s) => ({ id: s.id, label: s.label, checked: s.id === sort, run: () => setSort(s.id) })),
        ]}
      >
        <Button variant="outline" size="sm">
          <Icon name="sort" size={14} />
          정렬: {current.label}
          <Icon name="chevronDown" size={14} />
        </Button>
      </DropdownMenu>
    );
  },
  parameters: {
    docs: { description: { story: '`checked`를 준 항목은 `menuitemradio`가 되고 지금 고른 값에 체크가 붙어요. 버튼에는 고른 값을 적어 둡니다.' } },
  },
};

export const AlignEnd: Story = {
  name: '오른쪽 끝에 맞추기',
  render: (args) => (
    <div style={{ width: 640 }}>
      <PageHeader
        title="제품 런칭"
        description="작업 24개 · 3개 지남"
        actions={
          <>
            <Button size="sm">새 작업</Button>
            <DropdownMenu
              {...args}
              label="“제품 런칭” 프로젝트 메뉴"
              align="end"
              width={220}
              entries={[
                { id: 'rename', label: '이름 바꾸기', icon: icon('squarePen'), run: fn() },
                { id: 'share', label: '공유', icon: icon('share'), run: fn() },
                { id: 'archive', label: '보관', icon: icon('archive'), run: fn() },
                'sep',
                { id: 'delete', label: '프로젝트 삭제', icon: icon('trash'), danger: true, run: fn() },
              ]}
            >
              <IconButton aria-label="“제품 런칭” 더 보기">
                <Icon name="more" />
              </IconButton>
            </DropdownMenu>
          </>
        }
      />
    </div>
  ),
  parameters: {
    docs: { description: { story: '화면 오른쪽에 있는 버튼은 `align="end"`로 메뉴의 오른쪽 끝을 버튼에 맞춥니다.' } },
  },
};

export const ReadOnly: Story = {
  name: '고를 수 없는 항목',
  args: {
    label: '보기 전용 작업 메뉴',
    entries: [
      { title: '보기 전용 작업' },
      { id: 'open', label: '열기', hint: '↵', icon: icon('arrowUpRight'), run: fn() },
      { id: 'complete', label: '완료', hint: '⌘↵', icon: icon('checkCircle'), disabled: true },
      { id: 'priority', label: '우선순위', icon: icon('flag'), disabled: true, sub: () => [] },
      'sep',
      { id: 'link', label: '링크 복사', icon: icon('link'), run: fn() },
      'sep',
      { id: 'trash', label: '휴지통으로 옮기기', hint: '⌫', icon: icon('trash'), danger: true, disabled: true },
    ],
  },
  parameters: {
    docs: { description: { story: '쓰기 권한이 없으면 바꾸는 항목을 `disabled`로 둡니다. 화살표 키는 이 항목을 건너뛰어요.' } },
  },
};
