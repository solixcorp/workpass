import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { AutoTextarea, Input, Select, Textarea } from './Input';

const col = { display: 'grid', gap: 12, width: 320 } as const;

const meta = {
  title: '컴포넌트/Input',
  component: Input,
  args: { placeholder: '작업 이름', onChange: fn(), 'aria-label': '작업 이름' },
  argTypes: {
    invalid: { control: 'boolean' },
    disabled: { control: 'boolean' },
  },
  decorators: [(Story) => <div style={{ width: 320 }}>{Story()}</div>],
  parameters: {
    docs: {
      description: {
        component:
          '36px 높이의 글자 입력칸과 같은 모양의 `Select`, `Textarea`, 그리고 테두리 없이 내용만큼 늘어나는 `AutoTextarea`. 이름표가 보이면 Field와 함께 쓰고, 보이지 않으면 `aria-label`을 줍니다. `invalid`는 빨간 테두리와 `aria-invalid`를 함께 켭니다. 선택지가 다섯 개 이하이고 늘 보여야 하면 Select 대신 SegmentedControl을 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Input>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const States: Story = {
  name: '상태',
  render: () => (
    <div style={col}>
      <Input aria-label="비어 있음" placeholder="작업 이름" />
      <Input aria-label="값 있음" defaultValue="디자인 시안" />
      <Input aria-label="잘못된 값" invalid defaultValue="11월 31일" />
      <Input aria-label="바꿀 수 없음" disabled defaultValue="제품팀" />
      <Input aria-label="읽기 전용" readOnly defaultValue="https://obelisk.example/invite/7Q2K" />
    </div>
  ),
};

export const Types: Story = {
  name: '입력 종류',
  render: () => (
    <div style={col}>
      <Input aria-label="검색" type="search" placeholder="작업, 프로젝트 검색" />
      <Input aria-label="이메일" type="email" placeholder="name@example.com" />
      <Input aria-label="마감일" type="date" defaultValue="2026-11-28" />
      <Input aria-label="시작 시각" type="time" defaultValue="14:00" />
      <Input aria-label="예상 시간" inputMode="decimal" defaultValue="2.5" />
    </div>
  ),
};

export const LongValue: Story = {
  name: '긴 값',
  args: { defaultValue: '런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 화면의 문구와 순서를 다시 정리하기' },
};

export const SelectBox: Story = {
  name: 'Select',
  render: () => (
    <div style={col}>
      <Select aria-label="프로젝트" defaultValue="launch">
        <option value="">프로젝트 없음</option>
        <option value="launch">제품 런칭</option>
        <option value="interview">고객 인터뷰</option>
        <option value="hiring">채용</option>
      </Select>
      <Select aria-label="우선순위" invalid defaultValue="">
        <option value="">우선순위를 골라 주세요</option>
        <option value="high">높음</option>
        <option value="medium">보통</option>
        <option value="low">낮음</option>
      </Select>
      <Select aria-label="워크스페이스" disabled defaultValue="team">
        <option value="team">제품팀</option>
      </Select>
    </div>
  ),
};

export const TextareaBox: Story = {
  name: 'Textarea',
  render: () => (
    <div style={col}>
      <Textarea aria-label="메모" placeholder="작업에 필요한 내용을 적어 두세요" />
      <Textarea
        aria-label="메모"
        defaultValue={'시안 3종 비교\n- A: 기존 색 유지\n- B: 프로젝트 색 강조\n- C: 글자 위계만 조정\n\n11월 26일 (목) 리뷰 때 하나로 정해요.'}
        rows={6}
      />
      <Textarea aria-label="메모" invalid defaultValue="" placeholder="반려 사유를 적어 주세요" />
      <Textarea aria-label="메모" disabled defaultValue="보관된 작업의 메모는 바꿀 수 없어요." />
    </div>
  ),
};

export const TextareaBare: Story = {
  name: 'Textarea (bare)',
  render: () => (
    <div style={{ ...col, padding: 16, border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)' }}>
      <Textarea bare aria-label="메모" rows={3} defaultValue="상자 없이 다른 면 안에 바로 놓는 입력칸이에요. 상세 패널의 메모처럼요." />
    </div>
  ),
};

function AutoTextareaDemo({ initial }: { initial: string }) {
  const [value, setValue] = useState(initial);
  return (
    <div style={{ ...col, gap: 4 }}>
      <AutoTextarea aria-label="작업 이름" value={value} onChange={setValue} placeholder="작업 이름" />
      <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{value.length}자</span>
    </div>
  );
}

export const AutoGrow: Story = {
  name: 'AutoTextarea',
  render: () => (
    <div style={{ display: 'grid', gap: 24 }}>
      <AutoTextareaDemo initial="디자인 시안" />
      <AutoTextareaDemo initial="런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 화면의 문구와 순서를 다시 정리하고, 바뀐 화면으로 사용성 테스트를 한 번 더 하기" />
      <AutoTextareaDemo initial="" />
    </div>
  ),
  parameters: {
    docs: {
      description: {
        story: '테두리 없이 내용만큼 늘어나는 입력칸. 작업 제목과 메모를 그 자리에서 고칠 때 씁니다. 값은 `value`와 `onChange(text)`로 다룹니다.',
      },
    },
  },
};
