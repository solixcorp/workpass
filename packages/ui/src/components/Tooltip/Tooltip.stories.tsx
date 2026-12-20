import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Button, IconButton } from '../Button/Button';
import { TooltipLayer, tip } from './Tooltip';

const onClick = fn();

const meta = {
  title: '컴포넌트/Tooltip',
  component: TooltipLayer,
  parameters: {
    layout: 'padded',
    docs: {
      description: {
        component:
          '`tip(이름, { side, kbd, meta })`이 돌려주는 속성을 아무 요소에나 펼치면, 화면에 하나 있는 `<TooltipLayer />`가 마우스를 올리거나 키보드로 초점을 옮겼을 때 180ms 뒤에 이름을 보여 줍니다. 터치에서는 뜨지 않습니다. 아이콘만 있는 버튼의 이름과 단축키를 알려 주는 데 씁니다. 꼭 읽어야 하는 설명이나 누를 수 있는 내용은 넣지 않습니다(그때는 Popover). 이 Storybook에서는 미리보기 꾸밈이 TooltipLayer를 이미 붙여 둡니다. 앱에서는 루트 가까이에 한 번만 둡니다.',
      },
    },
  },
} satisfies Meta<typeof TooltipLayer>;

export default meta;
type Story = StoryObj<typeof meta>;

export const IconButtons: Story = {
  name: '아이콘 버튼',
  render: () => (
    <div style={{ display: 'flex', gap: 4, padding: 40 }}>
      <IconButton aria-label="새 작업" onClick={onClick} {...tip('새 작업', { side: 'bottom', kbd: 'N' })}>
        <Icon name="plus" />
      </IconButton>
      <IconButton aria-label="검색" onClick={onClick} {...tip('검색', { side: 'bottom', kbd: '⌘K' })}>
        <Icon name="search" />
      </IconButton>
      <IconButton aria-label="하루 미루기" onClick={onClick} {...tip('하루 미루기', { side: 'bottom', kbd: 'D' })}>
        <Icon name="postpone" />
      </IconButton>
      <IconButton aria-label="휴지통" onClick={onClick} {...tip('휴지통', { side: 'bottom', meta: 3 })}>
        <Icon name="trash" />
      </IconButton>
    </div>
  ),
};

export const Sides: Story = {
  name: '방향',
  render: () => (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, auto)', gap: 16, padding: 48, justifyContent: 'start' }}>
      {(['top', 'right', 'bottom', 'left'] as const).map((side) => (
        <Button key={side} variant="outline" size="sm" onClick={onClick} {...tip(`${side} 쪽에 떠요`, { side })}>
          {side}
        </Button>
      ))}
    </div>
  ),
  parameters: {
    docs: { description: { story: '기본은 `right`(사이드바용). 화면 끝에 닿으면 8px 안쪽으로 밀려 들어와요.' } },
  },
};

export const WithMetaAndKey: Story = {
  name: '부가 정보와 단축키',
  render: () => (
    <div style={{ display: 'flex', gap: 8, padding: 40 }}>
      <Button variant="ghost" size="sm" onClick={onClick} {...tip('오늘', { side: 'bottom', meta: 5, kbd: 'G T' })}>
        <Icon name="sun" size={14} /> 오늘
      </Button>
      <Button variant="ghost" size="sm" onClick={onClick} {...tip('예정', { side: 'bottom', meta: '12개', kbd: 'G U' })}>
        <Icon name="calendar" size={14} /> 예정
      </Button>
    </div>
  ),
  parameters: {
    docs: { description: { story: '`meta`는 흐린 숫자나 짧은 정보, `kbd`는 단축키예요. 이름 뒤에 차례로 붙어요.' } },
  },
};

export const Conditional: Story = {
  name: '조건부로 끄기',
  render: () => {
    const collapsed = false;
    return (
      <div style={{ display: 'flex', gap: 8, padding: 40 }}>
        <Button variant="ghost" size="sm" onClick={onClick} {...tip(collapsed && '오늘', { side: 'right' })}>
          <Icon name="sun" size={14} /> 오늘
        </Button>
        <span style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-3)', alignSelf: 'center' }}>글자가 보이면 툴팁을 띄우지 않아요</span>
      </div>
    );
  },
  parameters: {
    docs: {
      description: { story: '이름 자리에 `false`나 `null`을 주면 아무 속성도 붙지 않아요. 사이드바가 접혔을 때만 이름을 띄우는 식으로 씁니다.' },
    },
  },
};

export const LongLabel: Story = {
  name: '긴 이름',
  render: () => (
    <div style={{ padding: 40 }}>
      <IconButton
        aria-label="파급 예측"
        onClick={onClick}
        {...tip('이 작업이 하루 밀리면 "제품 런칭"의 다른 작업 3개와 11월 28일 (토) 마감이 함께 밀려요', { side: 'bottom' })}
      >
        <Icon name="ripple" />
      </IconButton>
    </div>
  ),
  parameters: {
    docs: { description: { story: '최대 폭은 280px. 이보다 길어질 설명이면 Popover로 옮기는 게 맞아요.' } },
  },
};
