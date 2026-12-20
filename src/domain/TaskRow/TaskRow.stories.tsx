import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState, type ReactNode } from 'react';
import { fn } from 'storybook/test';
import { Button, IconButton } from '../../components/Button/Button';
import { dissolve } from '../../lib/dissolve';
import { tip } from '../../components/Tooltip/Tooltip';
import { Icon } from '../../icons/Icon';
import { TaskRow, TaskRowMetaItem, TaskRowTitleInput, type TaskRowPerson, type TaskRowProps } from './TaskRow';

/* Labels are what the app formats for 2026년 11월 25일 (수) 오후 2:20. */

const people: TaskRowPerson[] = [
  { id: 'u1', name: '민겸' },
  { id: 'u2', name: '서연' },
  { id: 'u3', name: '지호' },
  { id: 'u4', name: '하준' },
  { id: 'u5', name: '유나' },
];

const launch = { name: '제품 런칭', color: 'blue' };

/** Rows pull 12px into the page gutter (their hover fill lines up with the text); give them room. */
function List({ width = 640, children }: { width?: number; children: ReactNode }) {
  return <div style={{ width, maxWidth: 'calc(100vw - 32px)', padding: '0 12px' }}>{children}</div>;
}

const meta = {
  title: '작업 화면/TaskRow',
  component: TaskRow,
  args: {
    id: 't1',
    title: '디자인 시안',
    status: 'todo',
    priority: 0,
    date: { label: '내일', tone: 'soon' },
    project: launch,
    onToggle: fn(),
    onOpen: fn(),
    onClick: fn(),
  },
  argTypes: {
    status: { control: 'inline-radio', options: ['todo', 'doing', 'done', 'canceled'] },
    priority: { control: 'inline-radio', options: [0, 1, 2, 3] },
  },
  decorators: [
    (Story) => (
      <List>
        <Story />
      </List>
    ),
  ],
  parameters: {
    docs: {
      description: {
        component:
          '목록의 작업 한 줄: 체크박스, 제목, 메타(날짜 · 선행/후속 · 시간 · 미룸 · 프로젝트 · 담당), 마우스를 올리면 나오는 동작 버튼. 날짜 문구와 톤, 사람 이름처럼 화면에 보일 값은 앱이 정해서 넘기고, 행은 그리기만 합니다. 행 전체에 `onClick`·`onKeyDown`·`ref`를 그대로 줄 수 있고, `data-task-row`로 목록의 키보드·드래그 선택이 행을 찾습니다. 넓은 행은 메타를 제목 줄 오른쪽에, 좁은 행은 제목 아래에 둡니다. 작업이 아닌 일반 목록에는 쓰지 마세요.',
      },
    },
  },
} satisfies Meta<typeof TaskRow>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Statuses: Story = {
  name: '상태',
  render: (args) => (
    <>
      <TaskRow {...args} id="s1" status="todo" title="디자인 시안" />
      <TaskRow {...args} id="s2" status="doing" title="랜딩 페이지 문구" priority={2} />
      <TaskRow {...args} id="s3" status="done" title="경쟁사 가격 조사" date={{ label: '어제', tone: 'done' }} />
      <TaskRow {...args} id="s4" status="canceled" title="오프라인 행사 대관" date={{ label: '11월 20일 (금)', tone: 'done' }} />
    </>
  ),
};

export const Dates: Story = {
  name: '날짜 톤',
  parameters: {
    docs: {
      description: {
        story: '지난 마감은 빨강, 오늘은 굵게, 한 시간 안에 닥친 마감은 주황, 이틀 안은 조금 진하게 보입니다. 지난 날짜와 남은 시간은 툴팁에 원래 날짜가 나옵니다.',
      },
    },
  },
  render: (args) => (
    <>
      <TaskRow {...args} id="d1" title="세금계산서 발행" date={{ label: '3일 지남', tone: 'overdue', full: '11월 22일 (일)' }} />
      <TaskRow {...args} id="d2" title="디자인 리뷰" date={{ label: '40분 남음', tone: 'imminent', full: '오늘 오후 3:00' }} />
      <TaskRow {...args} id="d3" title="주간 회의" date={{ label: '오늘 오후 4:00 – 5:00', tone: 'today' }} />
      <TaskRow {...args} id="d4" title="베타 공지 초안" date={{ label: '모레', tone: 'soon' }} />
      <TaskRow {...args} id="d5" title="출시 회고" date={{ label: '12월 4일 (금)', tone: 'default' }} />
      <TaskRow {...args} id="d6" title="워크숍" date={{ label: '11/30 (월) – 12/2 (수)', tone: 'default' }} fixed />
      <TaskRow {...args} id="d7" title="아이디어 정리" date={null} />
    </>
  ),
};

export const AllMeta: Story = {
  name: '메타 전부',
  args: {
    title: '결제 연동 QA',
    priority: 3,
    hasNotes: true,
    date: { label: '금요일', tone: 'default' },
    waitingOn: 2,
    blocking: 3,
    estimate: { label: '1시간 20분 / 3시간', tip: '예상 3시간 · 지금까지 1시간 20분' },
    postponed: 3,
    assignees: people.slice(0, 1),
  },
};

export const ManyAssignees: Story = {
  name: '담당자 여러 명',
  args: { title: '런칭 체크리스트 최종 점검', assignees: people, date: { label: '12월 1일 (화)', tone: 'default' } },
};

export const RunningTimer: Story = {
  name: '기록 중인 타이머',
  args: { status: 'doing', title: 'API 문서 정리', timer: '25분 / 1시간', date: { label: '오늘', tone: 'today' } },
};

export const Fixed: Story = {
  name: '고정 일정',
  render: (args) => (
    <>
      <TaskRow {...args} id="f1" title="투자사 미팅" fixed date={{ label: '목요일 오전 10:00', tone: 'default' }} />
      <TaskRow {...args} id="f2" title="분기 보고" fixed date={null} project={null} />
    </>
  ),
};

export const Selection: Story = {
  name: '선택 상태',
  parameters: {
    docs: {
      description: {
        story: '`selected`는 작업 패널에 열린 행, `picked`는 ⌘/Shift+클릭으로 함께 고른 행(`aria-selected`), `context`는 혼자 우클릭해 메뉴가 열린 행입니다.',
      },
    },
  },
  render: (args) => (
    <>
      <TaskRow {...args} id="p1" title="열린 작업 (selected)" selected />
      <TaskRow {...args} id="p2" title="함께 고른 작업 (picked)" picked />
      <TaskRow {...args} id="p3" title="함께 고른 작업 (picked)" picked />
      <TaskRow {...args} id="p4" title="우클릭한 작업 (context)" context />
      <TaskRow {...args} id="p5" title="아무 상태 없음" />
    </>
  ),
};

export const LongTitle: Story = {
  name: '긴 제목',
  args: {
    title: '다음 분기 제품 런칭을 위한 랜딩 페이지 카피, 가격표, 자주 묻는 질문, 온보딩 이메일 세 통을 한 번에 검토하고 법무팀 의견까지 반영하기',
    date: { label: '12월 4일 (금)', tone: 'default' },
    assignees: people.slice(0, 3),
    waitingOn: 1,
  },
};

export const Narrow: Story = {
  name: '좁은 폭',
  parameters: { docs: { description: { story: '내용 폭이 480px보다 좁으면 메타가 제목 아래로 내려갑니다.' } } },
  decorators: [
    (Story) => (
      <List width={340}>
        <Story />
      </List>
    ),
  ],
  args: { title: '디자인 시안 피드백 반영', date: { label: '3일 지남', tone: 'overdue', full: '11월 22일 (일)' }, assignees: people.slice(0, 2), postponed: 2 },
};

export const ReadOnly: Story = {
  name: '보기 전용',
  args: { readOnly: true, title: '다른 팀의 작업' },
};

function PostponeAction({ onOpen }: { onOpen: () => void }) {
  return (
    <IconButton
      aria-label="미루기 (영향 미리보기)"
      {...tip('미루기', { side: 'top', meta: '영향 미리보기' })}
      onClick={(e) => {
        e.stopPropagation();
        onOpen();
      }}
    >
      <Icon name="postpone" size={15} />
    </IconButton>
  );
}

export const WithActions: Story = {
  name: '동작 버튼',
  parameters: { docs: { description: { story: '`actions`에 넣은 버튼은 열기 버튼 앞에, 마우스를 올리거나 포커스가 있을 때 나옵니다. `actionsOpen`이면 계속 보입니다.' } } },
  args: { actions: <PostponeAction onOpen={fn()} />, actionsOpen: true },
};

export const Renaming: Story = {
  name: '제목 바꾸는 중',
  render: function Render(args) {
    const [value, setValue] = useState('디자인 시안');
    return (
      <TaskRow
        {...args}
        renamable
        titleEditor={<TaskRowTitleInput value={value} onChange={(e) => setValue(e.target.value)} aria-label="작업 제목" autoFocus />}
      />
    );
  },
};

export const Completing: Story = {
  name: '완료하기',
  parameters: { docs: { description: { story: '체크하면 원이 채워지고, 제목 위로 선이 왼쪽부터 그어진 뒤 글씨와 메타가 서서히 회색이 됩니다. 앱은 `TASK_ROW_COMPLETE_MS`(600ms) 동안 행을 그대로 두었다가 완료 목록으로 옮깁니다.' } } },
  render: function Render(args) {
    const [done, setDone] = useState(false);
    return (
      <TaskRow
        {...args}
        status={done ? 'done' : 'todo'}
        completing={done}
        onToggle={() => {
          args.onToggle?.();
          setDone((d) => !d);
        }}
      />
    );
  },
};

const list: TaskRowProps[] = [
  { id: 'l1', title: '세금계산서 발행', status: 'todo', priority: 3, date: { label: '어제 마감', tone: 'overdue', full: '11월 24일 (화)' }, postponed: 2 },
  { id: 'l2', title: '디자인 리뷰', status: 'doing', priority: 2, date: { label: '오늘 오후 3:00', tone: 'today' }, timer: '40분 / 1시간', project: launch },
  { id: 'l3', title: '베타 공지 초안', status: 'todo', date: { label: '내일', tone: 'soon' }, waitingOn: 1, project: launch, assignees: people.slice(1, 2) },
  { id: 'l4', title: '출시 회고', status: 'todo', priority: 1, date: { label: '12월 4일 (금)' }, blocking: 2, project: { name: '운영', color: 'green' }, assignees: people.slice(0, 3) },
  { id: 'l5', title: '아이디어 정리', status: 'todo', hasNotes: true },
  { id: 'l6', title: '경쟁사 가격 조사', status: 'done', date: { label: '월요일', tone: 'done' }, project: launch },
];

export const ShortList: Story = {
  name: '목록',
  render: (args) => (
    <>
      {list.map((row) => (
        <TaskRow key={row.id} onToggle={args.onToggle} onOpen={args.onOpen} onClick={args.onClick} {...row} />
      ))}
    </>
  ),
};

export const OtherSpace: Story = {
  name: '다른 공간의 작업 (모아보기)',
  args: {
    title: '브랜드 가이드 검토',
    date: { label: '3일 지남', tone: 'overdue' },
    project: { name: '리브랜딩', color: 'violet' },
    readOnly: true,
    metaStart: (
      <TaskRowMetaItem {...tip('보기 전용: 쓰기 권한이 없어요', { side: 'top' })}>
        <Icon name="eye" size={13} /> 보기 전용
      </TaskRowMetaItem>
    ),
    metaEnd: (
      <TaskRowMetaItem {...tip('열면 디자인 스튜디오(으)로 전환해요', { side: 'top' })}>
        <Icon name="users" size={13} /> 디자인 스튜디오
      </TaskRowMetaItem>
    ),
    openLabel: '디자인 스튜디오에서 열기',
    openIcon: 'arrowUpRight',
  },
  parameters: {
    docs: {
      description: {
        story:
          '`metaStart`(날짜 바로 뒤)와 `metaEnd`(맨 뒤)에 `TaskRowMetaItem`으로 앱만의 메타를 넣어요. 다른 공간으로 넘어가는 행은 `openLabel`과 `openIcon`으로 열기 버튼이 어디로 가는지 알려 줍니다.',
      },
    },
  },
};

export const TrashRow: Story = {
  name: '휴지통 행',
  args: {
    title: '출시 공지 초안',
    status: 'done',
    date: null,
    onOpen: undefined,
    leading: (
      <span style={{ display: 'inline-flex', width: 18, height: 20, alignItems: 'center', justifyContent: 'center', color: 'var(--text-4)' }} aria-hidden="true">
        <Icon name="checkCircle" size={18} />
      </span>
    ),
    metaStart: (
      <TaskRowMetaItem tone="warn" {...tip('12월 1일 (화)에 영구 삭제돼요', { side: 'top' })}>
        3일 후 영구 삭제
      </TaskRowMetaItem>
    ),
    actions: (
      <IconButton aria-label="영구 삭제" onClick={(e) => e.stopPropagation()} {...tip('영구 삭제', { side: 'top' })}>
        <Icon name="trash" size={15} />
      </IconButton>
    ),
  },
  parameters: {
    docs: {
      description: {
        story: '체크할 수 없는 행은 `leading`으로 체크박스 대신 상태 표시를 두고, `onOpen`을 빼면 열기 버튼도 사라져요. 그 자리는 `actions`(되살리기, 영구 삭제)가 씁니다.',
      },
    },
  },
};

const trashItems: { id: string; title: string; status: 'todo' | 'done' | 'canceled'; left: number; project?: { name: string; color: string } }[] = [
  { id: 'd1', title: '출시 공지 초안', status: 'done', left: 2, project: launch },
  { id: 'd2', title: '경쟁사 가격 조사 정리본', status: 'todo', left: 18, project: { name: '리서치', color: 'teal' } },
  { id: 'd3', title: '오프라인 행사 대관 문의', status: 'canceled', left: 27 },
  { id: 'd4', title: '베타 사용자 인터뷰 질문지', status: 'todo', left: 30, project: launch },
];

function TrashDemo() {
  const [items, setItems] = useState(trashItems);
  const [busy, setBusy] = useState(false);
  const purge = async (ids: string[]) => {
    setBusy(true);
    await dissolve(ids.map((id) => document.querySelector(`[data-task-row="${id}"]`)).filter((el): el is Element => el !== null));
    setItems((list) => list.filter((i) => !ids.includes(i.id)));
    setBusy(false);
  };
  return (
    <div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Button size="sm" variant="outline" disabled={busy || !items.length} onClick={() => void purge(items.map((i) => i.id))}>
          <Icon name="trash" size={14} /> 휴지통 비우기
        </Button>
        <Button size="sm" variant="ghost" disabled={busy || items.length === trashItems.length} onClick={() => setItems(trashItems)}>
          <Icon name="undo" size={14} /> 다시 채우기
        </Button>
      </div>
      {items.map((item) => (
        <TaskRow
          key={item.id}
          id={item.id}
          title={item.title}
          status={item.status}
          project={item.project ?? null}
          leading={
            <span style={{ display: 'inline-flex', width: 18, height: 20, alignItems: 'center', justifyContent: 'center', color: 'var(--text-4)' }} aria-hidden="true">
              <Icon name={item.status === 'done' ? 'checkCircle' : item.status === 'canceled' ? 'xCircle' : 'circle'} size={18} />
            </span>
          }
          metaStart={<TaskRowMetaItem tone={item.left <= 3 ? 'warn' : undefined}>{item.left}일 후 영구 삭제</TaskRowMetaItem>}
          metaEnd={
            !item.project && (
              <TaskRowMetaItem>
                <Icon name="inbox" size={13} /> 인박스
              </TaskRowMetaItem>
            )
          }
          actions={
            <IconButton
              aria-label="영구 삭제"
              disabled={busy}
              onClick={(e) => {
                e.stopPropagation();
                void purge([item.id]);
              }}
              {...tip('영구 삭제', { side: 'top' })}
            >
              <Icon name="trash" size={15} />
            </IconButton>
          }
        />
      ))}
      {!items.length && <p style={{ color: 'var(--text-3)', fontSize: 'var(--fs-sm)', padding: '12px 0' }}>휴지통이 비었어요.</p>}
    </div>
  );
}

export const PurgeDissolve: Story = {
  name: '영구 삭제 (먼지로 사라지기)',
  render: () => <TrashDemo />,
  parameters: {
    docs: {
      description: {
        story:
          '휴지통에서 영구 삭제하면 행이 자기 픽셀 그대로 먼지가 되어 왼쪽부터 흩날리고, 자리가 접힌 뒤 목록에서 빠져요. `dissolve(rows)`가 끝나기를 기다렸다가 상태에서 지우면 됩니다. 마우스를 올려 휴지통 버튼을 누르거나 "휴지통 비우기"를 눌러 보세요. 움직임 줄이기 설정에서는 옅어지며 접히기만 해요.',
      },
    },
  },
};
