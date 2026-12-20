import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState, type ComponentProps, type ReactNode } from 'react';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Button } from '../Button/Button';
import { Heading } from '../Heading/Heading';
import { Select } from '../Input/Input';
import { Segment, SegmentedControl } from '../Segmented/Segmented';
import { Switch } from '../Switch/Switch';
import { SettingRow } from './SettingRow';

/** A Switch with its own state. Like any wrapper used as `control`, it passes the aria-* props on. */
function Toggle({ initial, ...rest }: { initial: boolean } & Omit<ComponentProps<typeof Switch>, 'checked' | 'onChange'>) {
  const [on, setOn] = useState(initial);
  return <Switch checked={on} onChange={setOn} {...rest} />;
}

function Column({ width = 520, children }: { width?: number; children: ReactNode }) {
  return <div style={{ width }}>{children}</div>;
}

function Theme(props: ComponentProps<typeof SegmentedControl>) {
  const [theme, setTheme] = useState('system');
  return (
    <SegmentedControl role="group" size="sm" {...props}>
      {[
        ['system', '시스템'],
        ['light', '라이트'],
        ['dark', '다크'],
      ].map(([value, label]) => (
        <Segment key={value} aria-pressed={theme === value} onClick={() => setTheme(value!)}>
          {label}
        </Segment>
      ))}
    </SegmentedControl>
  );
}

const meta = {
  title: '컴포넌트/SettingRow',
  component: SettingRow,
  args: {
    title: '마감 알림',
    description: '마감 하루 전 오전 9시에 알려 드려요.',
    control: <Toggle initial />,
    controlName: 'title',
  },
  argTypes: {
    controlName: { control: 'inline-radio', options: ['title', 'own'] },
    control: { control: false },
  },
  render: (args) => (
    <Column>
      <SettingRow {...args} />
    </Column>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '설정 목록의 한 줄입니다. 왼쪽에 무엇을 정하는지(제목)와 한두 문장의 설명, 오른쪽에 컨트롤 하나를 둡니다. 컨트롤은 제목으로 이름이 붙고 설명이 덧붙어 읽혀요. 줄이 이어지면 사이에 테두리선이 생기고, 칸이 좁으면 컨트롤이 글 아래로 내려갑니다. 누르는 즉시 적용되는 설정에 씁니다. 저장 버튼을 눌러야 적용되는 폼에는 Field를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof SettingRow>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const List: Story = {
  name: '알림 설정 목록',
  render: () => (
    <Column>
      <Heading size="section">알림</Heading>
      <SettingRow title="마감 알림" description="마감 하루 전 오전 9시에 알려 드려요." control={<Toggle initial />} />
      <SettingRow title="지연 알림" description="다른 작업 때문에 마감이 밀리면 바로 알려 드려요." control={<Toggle initial />} />
      <SettingRow title="주간 요약" description="월요일 아침에 지난주 완료와 이번 주 계획을 보내 드려요." control={<Toggle initial={false} />} />
      <SettingRow
        title="이메일로도 받기"
        description="서버에 메일 설정이 없어서 지금은 쓸 수 없어요. 관리자에게 SMTP 설정을 요청해 주세요."
        control={<Toggle initial={false} disabled />}
      />
    </Column>
  ),
  parameters: {
    docs: { description: { story: '바꿀 수 없는 설정은 컨트롤만 `disabled`로 두고, 왜 그런지는 설명에 적습니다.' } },
  },
};

export const Controls: Story = {
  name: '여러 가지 컨트롤',
  render: () => (
    <Column>
      <SettingRow
        title="시간대"
        description="마감과 알림 시각을 이 시간대로 계산해요."
        control={
          <Select defaultValue="Asia/Seoul" style={{ width: 200 }}>
            <option value="Asia/Seoul">서울 (GMT+9)</option>
            <option value="Asia/Tokyo">도쿄 (GMT+9)</option>
            <option value="America/Los_Angeles">로스앤젤레스 (GMT-8)</option>
          </Select>
        }
      />
      <SettingRow
        title="한 주의 시작"
        control={
          <Select defaultValue="mon" style={{ width: 200 }}>
            <option value="sun">일요일</option>
            <option value="mon">월요일</option>
          </Select>
        }
      />
      <SettingRow title="테마" description="시스템을 고르면 기기 설정을 따라가요." control={<Theme />} />
    </Column>
  ),
};

export const OwnName: Story = {
  name: '동작 버튼',
  render: () => (
    <Column>
      <SettingRow
        title="Google 캘린더"
        description="고정 일정을 캘린더에서 가져오고, 마감을 캘린더에 보내요."
        controlName="own"
        control={
          <Button variant="outline" size="sm" onClick={fn()}>
            연결하기
          </Button>
        }
      />
      <SettingRow
        title="데이터 내보내기"
        description="모든 작업과 프로젝트를 JSON 파일 하나로 받아요."
        controlName="own"
        control={
          <Button variant="outline" size="sm" onClick={fn()}>
            <Icon name="download" size={14} />
            내보내기
          </Button>
        }
      />
      <SettingRow
        title="워크스페이스 나가기"
        description="맡은 작업은 담당자 없음으로 바뀌어요. 다시 들어오려면 관리자의 초대가 필요해요."
        controlName="own"
        control={
          <Button variant="dangerGhost" size="sm" onClick={fn()}>
            나가기
          </Button>
        }
      />
    </Column>
  ),
  parameters: {
    docs: {
      description: {
        story: '글자가 곧 동작인 버튼(`연결하기`)은 `controlName="own"`으로 제 이름을 지킵니다. 제목과 설명은 버튼의 설명으로 읽혀요.',
      },
    },
  },
};

export const Narrow: Story = {
  name: '좁은 칸',
  render: () => (
    <Column width={300}>
      <SettingRow
        title="시간대"
        description="마감과 알림 시각을 이 시간대로 계산해요."
        control={
          <Select defaultValue="Asia/Seoul">
            <option value="Asia/Seoul">서울 (GMT+9)</option>
          </Select>
        }
      />
      <SettingRow title="마감 알림" description="마감 하루 전 오전 9시에 알려 드려요." control={<Toggle initial />} />
    </Column>
  ),
  parameters: {
    docs: { description: { story: '글이 240px보다 좁아지면 컨트롤이 아래 줄로 내려가요.' } },
  },
};
