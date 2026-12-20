import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState, type CSSProperties } from 'react';
import { fn } from 'storybook/test';
import { Button } from '../Button/Button';
import { Field, Label } from '../Field/Field';
import { Input, Textarea } from '../Input/Input';
import { Tab, TabList, TabPanel, Tabs, type TabListProps } from './Tabs';

// A column that keeps the tab row as wide as its tabs (`full` stretches it); panels take the full width.
const stack: CSSProperties = { display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 12, width: 380 };
const wide: CSSProperties = { alignSelf: 'stretch' };
const body: CSSProperties = { ...wide, fontSize: 'var(--fs-sm)', color: 'var(--text-2)', lineHeight: 1.6 };

const STATUS = [
  { value: 'todo', label: '할 일 12', body: '오늘 마감인 디자인 시안을 포함해 할 일이 12개 있어요.' },
  { value: 'done', label: '완료 18', body: '이번 주에 끝낸 작업 18개예요. 가장 최근은 11월 27일에 끝낸 고객 인터뷰 정리예요.' },
  { value: 'trash', label: '휴지통 3', body: '휴지통에 있는 작업은 30일이 지나면 영구 삭제돼요.' },
];

function StatusTabs({ list, disabled }: { list?: TabListProps; disabled?: string }) {
  return (
    <>
      <TabList aria-label="작업 상태" {...list}>
        {STATUS.map((t) => (
          <Tab key={t.value} value={t.value} disabled={t.value === disabled}>
            {t.label}
          </Tab>
        ))}
      </TabList>
      {STATUS.map((t) => (
        <TabPanel key={t.value} value={t.value} style={body}>
          {t.body}
        </TabPanel>
      ))}
    </>
  );
}

const meta = {
  title: '컴포넌트/Tabs',
  component: Tabs,
  args: { defaultValue: 'todo', activation: 'auto', onValueChange: fn() },
  argTypes: {
    activation: { control: 'inline-radio', options: ['auto', 'manual'] },
  },
  render: (args) => (
    <Tabs {...args} style={stack}>
      <StatusTabs />
    </Tabs>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '같은 자리에서 내용 묶음을 바꿔 보는 탭입니다. `Tabs` 안에 `TabList`와 `Tab`, 탭마다 `TabPanel`을 두면 역할과 id, 키가 저절로 이어집니다. ← →와 Home End로 탭 사이를 옮기고, Tab 키는 고른 탭에서 바로 패널로 갑니다. 모습은 SegmentedControl과 같아요. 목록·타임라인처럼 같은 내용을 다르게 보여 주는 토글이나 거르기에는 SegmentedControl(`role="group"`, `aria-pressed`)을, 다른 페이지로 가는 것에는 링크를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Tabs>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Small: Story = {
  name: '작은 크기',
  render: (args) => (
    <Tabs {...args} style={stack}>
      <StatusTabs list={{ size: 'sm' }} />
    </Tabs>
  ),
};

export const Full: Story = {
  name: '가로 꽉 채움',
  render: (args) => (
    <Tabs {...args} style={{ ...stack, width: 420 }}>
      <StatusTabs list={{ full: true }} />
    </Tabs>
  ),
};

export const DisabledTab: Story = {
  name: '고를 수 없는 탭',
  render: (args) => (
    <Tabs {...args} style={stack}>
      <StatusTabs disabled="trash" />
      <span style={{ ...body, color: 'var(--text-3)' }}>휴지통은 이 프로젝트를 관리하는 사람만 볼 수 있어요.</span>
    </Tabs>
  ),
  parameters: {
    docs: { description: { story: '`disabled`인 탭은 흐려지고 화살표 키도 건너뜁니다. 왜 고를 수 없는지는 옆에 적어 주세요.' } },
  },
};

export const Manual: Story = {
  name: '눌러야 바뀌는 탭',
  args: { activation: 'manual' },
  parameters: {
    docs: {
      description: {
        story: '`activation="manual"`이면 ← →는 포커스만 옮기고, Enter나 Space를 눌러야 탭이 바뀝니다. 패널을 불러오는 데 시간이 걸릴 때 씁니다.',
      },
    },
  },
};

export const KeepMounted: Story = {
  name: '숨겨도 남는 내용',
  args: { defaultValue: 'summary' },
  render: (args) => (
    <Tabs {...args} style={stack}>
      <TabList aria-label="작업 편집">
        <Tab value="summary">요약</Tab>
        <Tab value="notes">메모</Tab>
      </TabList>
      <TabPanel value="summary" keepMounted style={wide}>
        <Field>
          <Label htmlFor="tab-title">제목</Label>
          <Input id="tab-title" defaultValue="디자인 시안" />
        </Field>
      </TabPanel>
      <TabPanel value="notes" keepMounted style={wide}>
        <Field>
          <Label htmlFor="tab-notes">메모</Label>
          <Textarea id="tab-notes" placeholder="리뷰에서 나온 의견을 적어 두세요" />
        </Field>
      </TabPanel>
    </Tabs>
  ),
  parameters: {
    docs: {
      description: {
        story: '`keepMounted`인 패널은 다른 탭을 골라도 숨기기만 해서, 입력하던 내용이 그대로 남아요. 기본은 숨긴 패널 안을 그리지 않습니다.',
      },
    },
  },
};

export const Controlled: Story = {
  name: '밖에서 정하는 값',
  render: function Render(args) {
    const [tab, setTab] = useState('todo');
    return (
      <Tabs
        {...args}
        value={tab}
        onValueChange={(v) => {
          args.onValueChange?.(v);
          setTab(v);
        }}
        style={stack}
      >
        <StatusTabs />
        <div>
          <Button variant="link" size="sm" onClick={() => setTab('done')}>
            완료한 작업 보기
          </Button>
        </div>
      </Tabs>
    );
  },
  parameters: {
    docs: {
      description: {
        story: '주소의 `?tab=done`처럼 앱이 고른 탭을 정할 때는 `value`와 `onValueChange`를 함께 넘깁니다.',
      },
    },
  },
};
