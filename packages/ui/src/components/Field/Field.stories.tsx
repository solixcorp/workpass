import type { Meta, StoryObj } from '@storybook/react-vite';
import { Button } from '../Button/Button';
import { Input, Select, Textarea } from '../Input/Input';
import { Field, HelpText, Label } from './Field';

const meta = {
  title: '컴포넌트/Field',
  component: Field,
  parameters: {
    docs: {
      description: {
        component:
          '입력 하나를 이름표(`Label`), 입력칸, 도움말(`HelpText`)과 함께 8px 간격으로 세로로 쌓습니다. `Label`의 `htmlFor`와 입력칸의 `id`를 맞추고, 도움말은 `aria-describedby`로 이어 줍니다. 체크박스나 스위치처럼 이름표가 옆에 붙는 입력에는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Field>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  render: (args) => (
    <Field {...args} style={{ width: 320 }}>
      <Label htmlFor="f-title">작업 이름</Label>
      <Input id="f-title" defaultValue="디자인 시안" aria-describedby="f-title-help" />
      <HelpText id="f-title-help">목록과 알림에 이 이름이 보여요.</HelpText>
    </Field>
  ),
};

export const Invalid: Story = {
  name: '잘못된 값',
  render: () => (
    <Field style={{ width: 320 }}>
      <Label htmlFor="f-due">마감일</Label>
      <Input id="f-due" invalid defaultValue="11월 31일" aria-describedby="f-due-help" />
      <HelpText id="f-due-help" tone="danger">
        11월은 30일까지 있어요. 날짜를 다시 골라 주세요.
      </HelpText>
    </Field>
  ),
  parameters: {
    docs: { description: { story: '입력칸은 빨간 테두리, 그 아래 도움말은 `tone="danger"`로 빨간 글씨가 돼요. 무엇이 틀렸고 어떻게 고치는지 도움말에 쓰고, 입력칸의 `aria-describedby`로 이어 줍니다.' } },
  },
};

export const Disabled: Story = {
  name: '바꿀 수 없음',
  render: () => (
    <Field style={{ width: 320 }}>
      <Label htmlFor="f-ws">워크스페이스</Label>
      <Input id="f-ws" disabled defaultValue="제품팀" aria-describedby="f-ws-help" />
      <HelpText id="f-ws-help">작업을 만든 뒤에는 워크스페이스를 바꿀 수 없어요.</HelpText>
    </Field>
  ),
};

export const WithSelect: Story = {
  name: 'Select와 함께',
  render: () => (
    <Field style={{ width: 320 }}>
      <Label htmlFor="f-project">프로젝트</Label>
      <Select id="f-project" defaultValue="launch">
        <option value="">프로젝트 없음</option>
        <option value="launch">제품 런칭</option>
        <option value="interview">고객 인터뷰</option>
        <option value="hiring">채용</option>
      </Select>
    </Field>
  ),
};

export const WithTextarea: Story = {
  name: 'Textarea와 함께',
  render: () => (
    <Field style={{ width: 360 }}>
      <Label htmlFor="f-notes">메모</Label>
      <Textarea id="f-notes" placeholder="작업에 필요한 내용을 적어 두세요" aria-describedby="f-notes-help" />
      <HelpText id="f-notes-help">마크다운 목록과 링크를 쓸 수 있어요.</HelpText>
    </Field>
  ),
};

export const Form: Story = {
  name: '폼 한 벌',
  render: () => (
    <form onSubmit={(e) => e.preventDefault()} style={{ width: 360, display: 'grid', gap: 20 }}>
      <Field>
        <Label htmlFor="ff-title">작업 이름</Label>
        <Input id="ff-title" defaultValue="디자인 시안" />
      </Field>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <Field>
          <Label htmlFor="ff-start">시작</Label>
          <Input id="ff-start" type="date" defaultValue="2026-11-25" />
        </Field>
        <Field>
          <Label htmlFor="ff-due">마감</Label>
          <Input id="ff-due" type="date" defaultValue="2026-11-28" />
        </Field>
      </div>
      <Field>
        <Label htmlFor="ff-estimate">예상 시간</Label>
        <Input id="ff-estimate" inputMode="decimal" placeholder="예: 2.5" aria-describedby="ff-estimate-help" />
        <HelpText id="ff-estimate-help">시간 단위로 적어요. 비워 두면 기록한 시간으로 추정해요.</HelpText>
      </Field>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <Button variant="outline">취소</Button>
        <Button variant="primary" type="submit">
          저장
        </Button>
      </div>
    </form>
  ),
};

export const LabelAsChild: Story = {
  name: '이름표를 다른 요소로 (asChild)',
  render: () => (
    <Field role="group" aria-labelledby="fg-remind" style={{ width: 320 }}>
      <Label asChild>
        <span id="fg-remind">알림 받을 시간</span>
      </Label>
      <Select aria-labelledby="fg-remind" defaultValue="9">
        <option value="8">오전 8시</option>
        <option value="9">오전 9시</option>
        <option value="18">오후 6시</option>
      </Select>
      <HelpText asChild>
        <span>매일 이 시간에 오늘 할 일을 보내 드려요.</span>
      </HelpText>
    </Field>
  ),
  parameters: {
    docs: { description: { story: '이름표가 `<label>`이 아니어야 할 때(묶음 제목 등) `asChild`로 다른 요소에 같은 모양을 입혀요.' } },
  },
};
