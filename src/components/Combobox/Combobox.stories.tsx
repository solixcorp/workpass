import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Avatar, AvatarStack } from '../Avatar/Avatar';
import { Button } from '../Button/Button';
import { Dot } from '../Dot/Dot';
import { Field, HelpText, Label } from '../Field/Field';
import { Combobox, type ComboboxOption } from './Combobox';

type Color = 'blue' | 'green' | 'amber' | 'slate' | 'pink' | 'violet';

const PROJECTS: { value: string; label: string; color: Color; count: number }[] = [
  { value: 'launch', label: '제품 런칭', color: 'blue', count: 24 },
  { value: 'interview', label: '고객 인터뷰', color: 'green', count: 8 },
  { value: 'hiring', label: '채용', color: 'amber', count: 7 },
  { value: 'office', label: '사무실 이전', color: 'slate', count: 3 },
  { value: 'brand', label: '브랜드 가이드 개편', color: 'pink', count: 12 },
  { value: 'research', label: '리서치', color: 'violet', count: 0 },
];

const projectOptions = (list = PROJECTS): ComboboxOption[] =>
  list.map((p) => ({ value: p.value, label: p.label, icon: <Dot project={p.color} style={{ margin: '0 3px' }} />, hint: p.count ? `${p.count}` : undefined }));

const PEOPLE = [
  { value: 'minji', label: '김민지', email: 'minji@obelisk.app' },
  { value: 'seojun', label: '이서준', email: 'seojun@obelisk.app' },
  { value: 'hayoon', label: '박하윤', email: 'hayoon@obelisk.app' },
  { value: 'doyun', label: '최도윤', email: 'doyun@obelisk.app' },
  { value: 'jiwoo', label: '정지우', email: 'jiwoo@obelisk.app', away: true },
];

const peopleOptions: ComboboxOption[] = PEOPLE.map((p) => ({
  value: p.value,
  label: p.label,
  icon: <Avatar name={p.label} size="xs" />,
  hint: p.away ? '초대 대기' : undefined,
  keywords: p.email,
  disabled: p.away,
}));

const ZONES: [string, string][] = [
  ['Pacific/Honolulu', '호놀룰루 (GMT-10)'],
  ['America/Anchorage', '앵커리지 (GMT-9)'],
  ['America/Los_Angeles', '로스앤젤레스 (GMT-8)'],
  ['America/Denver', '덴버 (GMT-7)'],
  ['America/Chicago', '시카고 (GMT-6)'],
  ['America/New_York', '뉴욕 (GMT-5)'],
  ['America/Sao_Paulo', '상파울루 (GMT-3)'],
  ['Atlantic/Reykjavik', '레이캬비크 (GMT+0)'],
  ['Europe/London', '런던 (GMT+0)'],
  ['Europe/Paris', '파리 (GMT+1)'],
  ['Europe/Berlin', '베를린 (GMT+1)'],
  ['Europe/Helsinki', '헬싱키 (GMT+2)'],
  ['Europe/Istanbul', '이스탄불 (GMT+3)'],
  ['Asia/Dubai', '두바이 (GMT+4)'],
  ['Asia/Kolkata', '콜카타 (GMT+5:30)'],
  ['Asia/Bangkok', '방콕 (GMT+7)'],
  ['Asia/Ho_Chi_Minh', '호찌민 (GMT+7)'],
  ['Asia/Singapore', '싱가포르 (GMT+8)'],
  ['Asia/Shanghai', '상하이 (GMT+8)'],
  ['Asia/Taipei', '타이베이 (GMT+8)'],
  ['Asia/Seoul', '서울 (GMT+9)'],
  ['Asia/Tokyo', '도쿄 (GMT+9)'],
  ['Australia/Sydney', '시드니 (GMT+11)'],
  ['Pacific/Auckland', '오클랜드 (GMT+13)'],
];

const meta = {
  title: '컴포넌트/Combobox',
  component: Combobox,
  args: {
    label: '프로젝트',
    options: projectOptions(),
    value: 'launch',
    placeholder: '프로젝트 없음',
    searchPlaceholder: '프로젝트 검색',
    onChange: fn(),
  },
  argTypes: {
    options: { control: false },
    children: { control: false },
  },
  render: function Render(args) {
    const [value, setValue] = useState<string | null>(args.multiple ? null : args.value);
    return (
      <div style={{ width: 280 }}>
        <Combobox
          {...args}
          multiple={false}
          value={value}
          onChange={(v) => {
            setValue(v);
            (args.onChange as (v: string) => void)(v);
          }}
        />
      </div>
    );
  },
  parameters: {
    // The list is fixed to the window, so in the docs page each story gets its own frame.
    docs: {
      story: { inline: false, height: '440px' },
      description: {
        component:
          '긴 목록에서 글자로 찾아 고르는 칸입니다(프로젝트, 사람, 시간대). 누르면 위에 검색 칸이 있는 목록이 열리고, ↑↓로 옮기고 Enter로 고르며, Esc나 Tab을 누르면 닫히고 포커스가 칸으로 돌아와요. 검색은 이름과 `keywords`(이메일 등)를 찾고, `ㅈㅍ`처럼 초성만 쳐도 찾아요. `multiple`이면 여러 개를 고르고 목록이 열린 채로 있어요. 고정된 선택지 몇 개는 Select를, 고르기 전에 모두 보여 줘야 하면 RadioGroup을 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Combobox>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  name: '프로젝트 고르기',
  parameters: {
    docs: { description: { story: '`ㄱㄱㅇ`(고객 인터뷰의 초성)이나 `인터뷰`를 치면 고객 인터뷰가 남아요. 초성은 띄어쓰기를 건너뛰고 찾아요.' } },
  },
};

export const Empty: Story = {
  name: '아직 안 고름',
  args: { value: null },
};

export const Multiple: Story = {
  name: '담당자 여러 명',
  render: function Render() {
    const [people, setPeople] = useState(['minji', 'hayoon']);
    return (
      <div style={{ width: 280 }}>
        <Field>
          <Label htmlFor="assignees">담당자</Label>
          <Combobox
            id="assignees"
            label="담당자"
            multiple
            options={peopleOptions}
            value={people}
            onChange={setPeople}
            placeholder="담당자 없음"
            searchPlaceholder="이름이나 이메일"
            emptyText="이 워크스페이스에 그런 멤버가 없어요"
          />
        </Field>
      </div>
    );
  },
  parameters: {
    docs: {
      description: {
        story: '`multiple`이면 Enter나 클릭이 고르기와 풀기를 오가고, 목록은 열린 채로 있어요. 이메일로도 찾을 수 있고, 아직 초대를 받지 않은 사람은 고를 수 없어요.',
      },
    },
  },
};

export const Create: Story = {
  name: '없으면 만들기',
  render: function Render() {
    const [list, setList] = useState(PROJECTS.slice(0, 4));
    const [value, setValue] = useState<string | null>(null);
    return (
      <div style={{ width: 280 }}>
        <Combobox
          label="프로젝트"
          options={projectOptions(list)}
          value={value}
          onChange={setValue}
          placeholder="프로젝트 없음"
          searchPlaceholder="찾거나 새로 만들기"
          onCreate={(name) => {
            const id = `new-${list.length}`;
            setList((l) => [...l, { value: id, label: name, color: 'slate', count: 0 }]);
            setValue(id);
          }}
          createLabel={(q) => `“${q}” 프로젝트 만들기`}
        />
      </div>
    );
  },
  parameters: {
    docs: {
      description: {
        story: '`onCreate`를 주면 친 글자와 똑같은 이름이 없을 때 맨 아래에 만들기 줄이 생겨요. 앱이 만들고 그것을 골라 둡니다.',
      },
    },
  },
};

export const LongList: Story = {
  name: '긴 목록',
  render: function Render() {
    const [zone, setZone] = useState<string | null>('Asia/Seoul');
    return (
      <div style={{ width: 280 }}>
        <Field>
          <Label htmlFor="zone">시간대</Label>
          <Combobox
            id="zone"
            label="시간대"
            options={ZONES.map(([value, label]) => ({ value, label, keywords: value }))}
            value={zone}
            onChange={setZone}
            searchPlaceholder="도시나 GMT"
            aria-describedby="zone-help"
          />
          <HelpText id="zone-help">마감과 알림 시각을 이 시간대로 계산해요.</HelpText>
        </Field>
      </div>
    );
  },
  parameters: {
    docs: { description: { story: '열면 고른 항목이 보이도록 스크롤돼요. `keywords`에 영어 이름(`Asia/Seoul`)을 넣어 두면 그것으로도 찾아요.' } },
  },
};

export const CustomTrigger: Story = {
  name: '직접 만든 버튼',
  render: function Render() {
    const [project, setProject] = useState<string | null>('launch');
    const [people, setPeople] = useState(['minji', 'seojun']);
    const current = PROJECTS.find((p) => p.value === project);
    return (
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Combobox label="프로젝트" options={projectOptions()} value={project} onChange={setProject} searchPlaceholder="프로젝트 검색">
          <Button variant="ghost" size="sm">
            {current ? <Dot project={current.color} /> : null}
            {current?.label ?? '프로젝트 없음'}
          </Button>
        </Combobox>
        <Combobox label="담당자" multiple options={peopleOptions} value={people} onChange={setPeople} searchPlaceholder="이름이나 이메일">
          <Button variant="ghost" size="sm">
            <AvatarStack people={people.map((id) => ({ id, name: PEOPLE.find((p) => p.value === id)?.label }))} size="xs" />
            {people.length ? `${people.length}명` : '담당자 없음'}
          </Button>
        </Combobox>
      </div>
    );
  },
  parameters: {
    docs: {
      description: {
        story: '작업 패널의 메타 줄처럼 상자 모양이 어울리지 않는 곳에서는 버튼을 자식으로 넘깁니다. 버튼의 글자가 지금 값이 되도록 적어 주세요.',
      },
    },
  },
};

export const States: Story = {
  name: '잘못된 값과 바꿀 수 없음',
  render: () => (
    <div style={{ width: 280, display: 'grid', gap: 16 }}>
      <Field>
        <Label htmlFor="c-invalid">프로젝트</Label>
        <Combobox id="c-invalid" label="프로젝트" options={projectOptions()} value={null} onChange={fn()} placeholder="프로젝트를 골라 주세요" invalid aria-describedby="c-invalid-help" />
        <HelpText id="c-invalid-help" tone="danger">
          반복 작업은 프로젝트가 있어야 해요.
        </HelpText>
      </Field>
      <Field>
        <Label htmlFor="c-disabled">프로젝트</Label>
        <Combobox id="c-disabled" label="프로젝트" options={projectOptions()} value="launch" onChange={fn()} disabled />
      </Field>
    </div>
  ),
};
