import type { Meta, StoryObj } from '@storybook/react-vite';
import { useRef, useState, type ReactNode } from 'react';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Button } from '../Button/Button';
import { Dot } from '../Dot/Dot';
import { MenuHint, MenuItem, MenuLabel, MenuSeparator } from '../Menu/Menu';
import { Popover, PopoverSurface } from './Popover';

function Anchored({
  label,
  align,
  width,
  initiallyOpen = false,
  onClose,
  children,
}: {
  label: ReactNode;
  align?: 'start' | 'end';
  width?: number;
  initiallyOpen?: boolean;
  onClose?: () => void;
  children: (close: () => void) => ReactNode;
}) {
  const anchor = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(initiallyOpen);
  const close = () => {
    setOpen(false);
    onClose?.();
  };
  return (
    <>
      <Button ref={anchor} variant="outline" size="sm" aria-expanded={open} aria-haspopup="menu" onClick={() => setOpen((o) => !o)}>
        {label}
      </Button>
      <Popover anchor={anchor} open={open} onClose={close} align={align} width={width}>
        {children(close)}
      </Popover>
    </>
  );
}

const meta = {
  title: '컴포넌트/Popover',
  component: Popover,
  args: {
    anchor: { current: null },
    open: false,
    onClose: fn(),
    children: null,
    align: 'start',
  },
  argTypes: {
    anchor: { control: false },
    open: { control: false },
    children: { control: false },
    align: { control: 'inline-radio', options: ['start', 'end'] },
    width: { control: { type: 'number', min: 160, max: 400, step: 20 } },
  },
  render: (args) => (
    <Anchored label={<>프로젝트 <Icon name="chevronDown" size={14} /></>} align={args.align} width={args.width} onClose={args.onClose}>
      {(close) => (
        <>
          <MenuLabel>프로젝트로 옮기기</MenuLabel>
          {[
            { name: '제품 런칭', color: 'blue' },
            { name: '고객 인터뷰', color: 'green' },
            { name: '채용', color: 'amber' },
          ].map((p) => (
            <MenuItem key={p.name} onClick={close}>
              <Dot project={p.color} /> {p.name}
            </MenuItem>
          ))}
        </>
      )}
    </Anchored>
  ),
  decorators: [(Story) => <div style={{ minHeight: 220, padding: 8 }}>{Story()}</div>],
  parameters: {
    layout: 'padded',
    docs: {
      description: {
        component:
          '버튼에 매달려 뜨는 패널. 아래로 열리고 자리가 없으면 위로 뒤집히며, 화면 가장자리에서 8px 안쪽에 머뭅니다. 바깥을 누르거나 Esc를 누르면 닫히고, 매단 버튼을 다시 눌러도 닫힙니다. 메뉴, 날짜 고르기처럼 짧은 선택에 씁니다. 입력이 여러 개이거나 확인이 필요한 일은 Modal을, 마우스를 올렸을 때의 짧은 설명은 Tooltip을 씁니다. 스스로 위치를 정하는 패널(포인터 위치의 우클릭 메뉴)에는 모양만 가져다 쓰는 `PopoverSurface`를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Popover>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Open: Story = {
  name: '열린 상태',
  render: (args) => (
    <Anchored label={<><Icon name="more" /> 더 보기</>} initiallyOpen onClose={args.onClose}>
      {(close) => (
        <>
          <MenuItem onClick={close}>
            <Icon name="postpone" /> 하루 미루기 <MenuHint>D</MenuHint>
          </MenuItem>
          <MenuItem onClick={close}>
            <Icon name="copy" /> 링크 복사
          </MenuItem>
          <MenuSeparator />
          <MenuItem tone="danger" onClick={close}>
            <Icon name="trash" /> 휴지통으로
          </MenuItem>
        </>
      )}
    </Anchored>
  ),
};

export const AlignEnd: Story = {
  name: '오른쪽 끝에 맞춤',
  args: { align: 'end' },
  render: (args) => (
    <div style={{ display: 'flex', justifyContent: 'flex-end', width: 360 }}>
      <Anchored label="보기 설정" align={args.align} width={220} onClose={args.onClose}>
        {(close) => (
          <>
            <MenuLabel>정렬</MenuLabel>
            <MenuItem selected onClick={close}>
              마감 순 <MenuHint><Icon name="check" size={14} /></MenuHint>
            </MenuItem>
            <MenuItem onClick={close}>우선순위 순</MenuItem>
            <MenuItem onClick={close}>만든 순</MenuItem>
          </>
        )}
      </Anchored>
    </div>
  ),
};

export const Content: Story = {
  name: '메뉴가 아닌 내용',
  render: (args) => (
    <Anchored label={<><Icon name="info" /> 예상 완료일</>} width={280} onClose={args.onClose}>
      {() => (
        <div style={{ display: 'grid', gap: 6, padding: '8px 10px', fontSize: 'var(--fs-sm)', lineHeight: 1.55, color: 'var(--text-2)' }}>
          <span style={{ color: 'var(--text)', fontWeight: 600, fontSize: 'var(--fs-base)' }}>11월 27일 (금)에 끝날 확률 85%</span>
          <span>지난 30일 동안 기록한 시간과 남은 작업 12개의 예상 시간으로 계산했어요.</span>
        </div>
      )}
    </Anchored>
  ),
};

export const Surface: Story = {
  name: 'PopoverSurface',
  render: () => (
    <PopoverSurface style={{ position: 'relative', width: 220, animation: 'none' }}>
      <MenuItem>
        <Icon name="external" /> 열기
      </MenuItem>
      <MenuItem>
        <Icon name="calendar" /> 날짜 바꾸기
      </MenuItem>
    </PopoverSurface>
  ),
  parameters: {
    docs: {
      description: {
        story: '패널 모양만 있는 요소. 원래 `position: fixed`라 스스로 `top`/`left`를 정해야 해요. 여기서는 보여 주려고 제자리에 두었어요.',
      },
    },
  },
};
