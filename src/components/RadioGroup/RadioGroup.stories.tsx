import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Button } from '../Button/Button';
import { Field, HelpText, Label } from '../Field/Field';
import { Radio, RadioGroup } from './RadioGroup';

const ROLES = [
  { value: 'view', label: '보기', description: '작업과 일정을 보고 댓글만 남길 수 있어요.' },
  { value: 'edit', label: '편집', description: '작업을 만들고 고치고, 담당자와 날짜를 바꿀 수 있어요.' },
  { value: 'manage', label: '관리', description: '편집에 더해 멤버를 초대하고 프로젝트를 지울 수 있어요.' },
];

const meta = {
  title: '컴포넌트/RadioGroup',
  component: RadioGroup,
  args: { defaultValue: 'edit', inline: false, disabled: false, onValueChange: fn(), 'aria-label': '권한' },
  render: (args) => (
    <div style={{ width: 380 }}>
      <RadioGroup {...args}>
        {ROLES.map((r) => (
          <Radio key={r.value} {...r} />
        ))}
      </RadioGroup>
    </div>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '몇 개 중 하나를 고르는데, 고르기 전에 선택지와 그 결과를 모두 보여 줘야 할 때 씁니다(권한, 반복 규칙, 내보낼 범위). 선택지마다 한 줄 설명을 붙일 수 있고, 줄 전체가 눌려요. 브라우저 기본 라디오라 ↑↓ ← →로 고르고 Tab은 고른 것으로 갑니다. 짧은 선택지가 두세 개이고 바로 적용되면 SegmentedControl을, 많으면 Select나 Combobox를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof RadioGroup>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = { name: '설명 있는 선택지' };

export const Inline: Story = {
  name: '한 줄로',
  args: { defaultValue: 'mon', 'aria-label': '한 주의 시작' },
  render: (args) => (
    <RadioGroup {...args} inline>
      <Radio value="sun" label="일요일" />
      <Radio value="mon" label="월요일" />
    </RadioGroup>
  ),
};

export const InForm: Story = {
  name: '폼 안에서',
  render: function Render(args) {
    const [scope, setScope] = useState<string | null>(null);
    const [tried, setTried] = useState(false);
    const missing = tried && !scope;
    return (
      <form
        style={{ width: 380, display: 'grid', gap: 16 }}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          setTried(true);
        }}
      >
        <Field>
          <Label id="scope-label" asChild>
            <span>내보낼 범위</span>
          </Label>
          <RadioGroup
            aria-labelledby="scope-label"
            aria-describedby={missing ? 'scope-help' : undefined}
            name="scope"
            value={scope}
            onValueChange={(v) => {
              args.onValueChange?.(v);
              setScope(v);
            }}
            required
          >
            <Radio value="project" label="이 프로젝트" description="제품 런칭의 작업 24개" />
            <Radio value="workspace" label="워크스페이스 전체" description="프로젝트 6개, 작업 182개" />
          </RadioGroup>
          {missing && (
            <HelpText id="scope-help" tone="danger">
              내보낼 범위를 골라 주세요.
            </HelpText>
          )}
        </Field>
        <div>
          <Button type="submit" size="sm">
            내보내기
          </Button>
        </div>
      </form>
    );
  },
  parameters: {
    docs: {
      description: {
        story: '처음에 아무것도 고르지 않으려면 `value={null}`로 둡니다. 고르지 않고 보내면 아래에 이유를 적고 `aria-describedby`로 잇습니다.',
      },
    },
  },
};

export const DisabledOption: Story = {
  name: '고를 수 없는 선택지',
  args: { defaultValue: 'edit' },
  render: (args) => (
    <div style={{ width: 380 }}>
      <RadioGroup {...args}>
        <Radio {...ROLES[0]!} />
        <Radio {...ROLES[1]!} />
        <Radio {...ROLES[2]!} disabled description="관리 권한은 워크스페이스 관리자만 줄 수 있어요." />
      </RadioGroup>
    </div>
  ),
  parameters: {
    docs: { description: { story: '`disabled`인 선택지는 흐려지고 화살표 키도 건너뛰어요. 왜 고를 수 없는지는 설명에 적습니다.' } },
  },
};

export const Disabled: Story = {
  name: '전체를 바꿀 수 없음',
  args: { disabled: true },
};
