import type { Meta, StoryObj } from '@storybook/react-vite';
import type { ReactNode } from 'react';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Dot } from '../Dot/Dot';
import { PopoverSurface } from '../Popover/Popover';
import { MenuHint, MenuItem, MenuLabel, MenuSeparator } from './Menu';

/** PopoverSurface is `position: fixed` (it places itself); in the docs it sits in the flow. */
function Panel({ children, width = 240 }: { children: ReactNode; width?: number }) {
  return (
    <PopoverSurface role="menu" style={{ position: 'relative', width, animation: 'none' }}>
      {children}
    </PopoverSurface>
  );
}

const meta = {
  title: '컴포넌트/Menu',
  component: MenuItem,
  args: { children: '열기', onClick: fn() },
  argTypes: {
    tone: { control: 'inline-radio', options: [undefined, 'danger'] },
  },
  render: (args) => (
    <Panel>
      <MenuItem role="menuitem" {...args} />
    </Panel>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '팝오버와 우클릭 메뉴 안의 36px 행. 아이콘은 흐리게, 단축키나 부가 정보는 끝의 `MenuHint`에 둡니다. 묶음은 `MenuLabel`과 `MenuSeparator`로 나누고, 지우는 동작은 `tone="danger"`로 맨 아래에 둡니다. `active`는 화살표 키로 가리킨 행, `selected`는 지금 고른 값입니다. 버튼에서 여는 메뉴는 `DropdownMenu`, 우클릭 메뉴는 `ContextMenu`가 이 행들을 그리고 키와 포커스까지 맡으니, 직접 짜기 전에 그 둘을 먼저 봅니다. 화면에 늘 보이는 목록이나 내비게이션에는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof MenuItem>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const TaskMenu: Story = {
  name: '작업 메뉴',
  render: (args) => (
    <Panel>
      <MenuItem role="menuitem" onClick={args.onClick}>
        <Icon name="external" /> 열기 <MenuHint>↵</MenuHint>
      </MenuItem>
      <MenuItem role="menuitem" onClick={args.onClick} active>
        <Icon name="postpone" /> 하루 미루기 <MenuHint>D</MenuHint>
      </MenuItem>
      <MenuItem role="menuitem" onClick={args.onClick}>
        <Icon name="calendar" /> 날짜 바꾸기
      </MenuItem>
      <MenuItem role="menuitem" onClick={args.onClick}>
        <Icon name="copy" /> 링크 복사 <MenuHint>⌘C</MenuHint>
      </MenuItem>
      <MenuSeparator />
      <MenuLabel>우선순위</MenuLabel>
      <MenuItem role="menuitemradio" aria-checked onClick={args.onClick} selected>
        <Icon name="flag" /> 높음 <MenuHint><Icon name="check" size={14} /></MenuHint>
      </MenuItem>
      <MenuItem role="menuitemradio" aria-checked={false} onClick={args.onClick}>
        <Icon name="flag" /> 보통
      </MenuItem>
      <MenuItem role="menuitemradio" aria-checked={false} onClick={args.onClick}>
        <Icon name="flag" /> 낮음
      </MenuItem>
      <MenuSeparator />
      <MenuItem role="menuitem" tone="danger" onClick={args.onClick}>
        <Icon name="trash" /> 휴지통으로 <MenuHint>Delete</MenuHint>
      </MenuItem>
    </Panel>
  ),
};

export const States: Story = {
  name: '상태',
  render: () => (
    <Panel>
      <MenuItem role="menuitem">기본</MenuItem>
      <MenuItem role="menuitem" active>
        active (키보드로 가리킴)
      </MenuItem>
      <MenuItem role="menuitem" selected>
        <Icon name="check" /> selected (지금 값)
      </MenuItem>
      <MenuItem role="menuitem" disabled>
        disabled
      </MenuItem>
      <MenuItem role="menuitem" tone="danger">
        <Icon name="trash" /> tone="danger"
      </MenuItem>
    </Panel>
  ),
};

export const ProjectPicker: Story = {
  name: '프로젝트 고르기',
  render: () => (
    <Panel width={220}>
      <MenuLabel>프로젝트로 옮기기</MenuLabel>
      {[
        { name: '제품 런칭', color: 'blue', selected: true },
        { name: '고객 인터뷰', color: 'green' },
        { name: '채용', color: 'amber' },
        { name: '사무실 이전', color: 'slate' },
      ].map((p) => (
        <MenuItem key={p.name} role="menuitemradio" aria-checked={!!p.selected} selected={p.selected}>
          <Dot project={p.color} /> {p.name}
          {p.selected && (
            <MenuHint>
              <Icon name="check" size={14} />
            </MenuHint>
          )}
        </MenuItem>
      ))}
      <MenuSeparator />
      <MenuItem role="menuitem">
        <Icon name="plus" /> 새 프로젝트
      </MenuItem>
    </Panel>
  ),
};

export const LongText: Story = {
  name: '긴 문장',
  render: () => (
    <Panel width={240}>
      <MenuLabel>2026년 상반기 제품 런칭과 함께 진행할 마케팅 캠페인</MenuLabel>
      <MenuItem role="menuitem">
        <Icon name="folder" /> 런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 문구 정리하기
      </MenuItem>
      <MenuItem role="menuitem">
        <Icon name="calendarClock" /> 다음 주 월요일로 <MenuHint>11월 30일 (월)</MenuHint>
      </MenuItem>
    </Panel>
  ),
  parameters: {
    docs: { description: { story: '행 글자는 줄바꿈되고, `MenuLabel`과 `MenuHint`는 한 줄로 유지돼요.' } },
  },
};

export const AsLink: Story = {
  name: '링크로 (asChild)',
  render: () => (
    <Panel>
      <MenuItem asChild role="menuitem">
        <a href="#settings" onClick={(e) => e.preventDefault()}>
          <Icon name="settings" /> 설정
        </a>
      </MenuItem>
      <MenuItem asChild role="menuitem">
        <a href="#help" onClick={(e) => e.preventDefault()}>
          <Icon name="keyboard" /> 단축키 <MenuHint>?</MenuHint>
        </a>
      </MenuItem>
    </Panel>
  ),
};
