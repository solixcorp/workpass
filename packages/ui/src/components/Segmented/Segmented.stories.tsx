import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Icon, type IconName } from '../../icons/Icon';
import { Segment, SegmentedControl } from './Segmented';

type Option = { value: string; label: string; icon?: IconName };

function Toggle({
  options,
  initial,
  size,
  full,
  onChange,
  iconOnly,
}: {
  options: Option[];
  initial: string;
  size?: 'sm' | 'md';
  full?: boolean;
  onChange?: (v: string) => void;
  iconOnly?: boolean;
}) {
  const [value, setValue] = useState(initial);
  return (
    <SegmentedControl role="group" aria-label="보기" size={size} full={full}>
      {options.map((o) => (
        <Segment
          key={o.value}
          active={value === o.value}
          aria-pressed={value === o.value}
          aria-label={iconOnly ? o.label : undefined}
          onClick={() => {
            setValue(o.value);
            onChange?.(o.value);
          }}
        >
          {o.icon && <Icon name={o.icon} size={14} />}
          {!iconOnly && o.label}
        </Segment>
      ))}
    </SegmentedControl>
  );
}

const VIEWS: Option[] = [
  { value: 'list', label: '목록', icon: 'list' },
  { value: 'timeline', label: '타임라인', icon: 'timeline' },
  { value: 'calendar', label: '달력', icon: 'calendar' },
];

const meta = {
  title: '컴포넌트/Segmented',
  component: SegmentedControl,
  args: { size: 'md', full: false },
  argTypes: {
    size: { control: 'inline-radio', options: ['sm', 'md'] },
  },
  render: (args) => <Toggle options={VIEWS.map((o) => ({ value: o.value, label: o.label }))} initial="list" size={args.size} full={args.full} onChange={fn()} />,
  parameters: {
    docs: {
      description: {
        component:
          '두세 개에서 다섯 개 사이의 선택지를 한 줄 알약 안에 늘어놓습니다. 보기 바꾸기(목록·타임라인·달력), 기간(일·주·월)처럼 늘 보여야 하고 바로 바뀌는 선택에 씁니다. 토글이면 `role="group"`과 `aria-pressed`를 줍니다. 아래에 패널을 바꿔 보이는 탭이면 같은 모습의 `Tabs`를 씁니다(키와 id가 이어져 있어요). 선택지가 많거나 길면 Select를, 켜고 끄기 하나는 Switch를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof SegmentedControl>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const WithIcons: Story = {
  name: '아이콘과 함께',
  render: () => <Toggle options={VIEWS} initial="timeline" />,
};

export const IconOnly: Story = {
  name: '아이콘만',
  render: () => <Toggle options={VIEWS} initial="list" size="sm" iconOnly />,
  parameters: {
    docs: { description: { story: '글자가 없으면 각 Segment에 `aria-label`을 줍니다.' } },
  },
};

export const Small: Story = {
  name: '작은 크기',
  render: () => (
    <Toggle
      options={[
        { value: 'day', label: '일' },
        { value: 'week', label: '주' },
        { value: 'month', label: '월' },
      ]}
      initial="week"
      size="sm"
    />
  ),
};

export const Full: Story = {
  name: '가로 꽉 채움',
  render: () => (
    <div style={{ width: 360 }}>
      <Toggle
        options={[
          { value: 'system', label: '시스템', icon: 'monitor' },
          { value: 'light', label: '라이트', icon: 'sun' },
          { value: 'dark', label: '다크', icon: 'moon' },
        ]}
        initial="system"
        full
      />
    </div>
  ),
};

export const LongLabels: Story = {
  name: '긴 선택지',
  render: () => (
    <div style={{ width: 280 }}>
      <Toggle
        options={[
          { value: 'mine', label: '내가 맡은 작업' },
          { value: 'team', label: '팀 전체 작업' },
          { value: 'unassigned', label: '담당자 없는 작업' },
        ]}
        initial="mine"
        size="sm"
      />
    </div>
  ),
  parameters: {
    docs: { description: { story: '줄바꿈하지 않고 가로로 스크롤돼요. 이렇게 길어지면 Select가 더 맞아요.' } },
  },
};

export const DisabledSegment: Story = {
  name: '고를 수 없는 선택지',
  render: () => (
    <SegmentedControl role="group" aria-label="보기">
      <Segment aria-pressed>목록</Segment>
      <Segment aria-pressed={false}>시간표</Segment>
      <Segment aria-pressed={false} disabled>
        타임라인
      </Segment>
    </SegmentedControl>
  ),
  parameters: {
    docs: { description: { story: '`disabled`인 선택지는 흐려지고 눌리지 않아요. 왜 고를 수 없는지는 옆이나 툴팁으로 알려 주세요.' } },
  },
};
