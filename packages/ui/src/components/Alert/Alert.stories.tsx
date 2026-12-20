import type { Meta, StoryObj } from '@storybook/react-vite';
import { Icon } from '../../icons/Icon';
import { Button } from '../Button/Button';
import { Alert, AlertDescription, AlertTitle } from './Alert';

const meta = {
  title: '컴포넌트/Alert',
  component: Alert,
  args: { tone: 'warn' },
  argTypes: {
    tone: { control: 'inline-radio', options: [undefined, 'danger', 'warn', 'ok', 'info'] },
  },
  render: (args) => (
    <Alert {...args} style={{ width: 480 }}>
      <Icon name="alert" />
      <AlertTitle>"디자인 시안"이 이틀 밀리고 있어요</AlertTitle>
      <AlertDescription>이대로면 "제품 런칭" 마감인 11월 28일 (토)을 하루 넘겨요.</AlertDescription>
    </Alert>
  ),
  parameters: {
    docs: {
      description: {
        component:
          '화면 안에 머무는 안내 블록. 연한 바탕 위에 제목과 설명을 두고, 톤은 의미가 있을 때만 고릅니다: 지연·충돌은 `danger`, 밀리는 중은 `warn`, 끝났거나 순조로우면 `ok`, 진행 안내는 `info`. 테두리나 가장자리 색 띠는 쓰지 않습니다. 잠깐 떴다 사라지는 결과 알림은 Toast, 한 줄짜리 상태 표시는 Badge를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Alert>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Tones: Story = {
  name: '톤',
  render: () => (
    <div style={{ display: 'grid', gap: 12, width: 480 }}>
      <Alert tone="danger">
        <Icon name="alertCircle" />
        <AlertTitle>마감을 넘긴 작업이 2개 있어요</AlertTitle>
        <AlertDescription>"디자인 시안"은 11월 24일 (화)이 마감이었어요.</AlertDescription>
      </Alert>
      <Alert tone="warn">
        <Icon name="alert" />
        <AlertTitle>여유가 하루 남았어요</AlertTitle>
        <AlertDescription>"QA 체크리스트"가 하루 더 밀리면 런칭일이 바뀌어요.</AlertDescription>
      </Alert>
      <Alert tone="ok">
        <Icon name="checkCircle" />
        <AlertTitle>이번 주 작업이 모두 일정 안에 있어요</AlertTitle>
        <AlertDescription>전체 완료 예상은 11월 27일 (금)이에요.</AlertDescription>
      </Alert>
      <Alert tone="info">
        <Icon name="info" />
        <AlertTitle>데이터를 옮기는 중이에요</AlertTitle>
        <AlertDescription>끝나면 이 화면에서 알려 드려요. 창을 닫아도 계속 진행돼요.</AlertDescription>
      </Alert>
      <Alert>
        <Icon name="info" />
        <AlertTitle>톤 없음</AlertTitle>
        <AlertDescription>의미 없는 안내는 중립 바탕으로 둡니다.</AlertDescription>
      </Alert>
    </div>
  ),
};

export const WithoutIcon: Story = {
  name: '아이콘 없이',
  render: (args) => (
    <Alert {...args} style={{ width: 480 }}>
      <AlertTitle>"제품 런칭"에서 3개 작업이 밀려요</AlertTitle>
      <AlertDescription>파급 예측에서 어떤 작업이 영향을 받는지 볼 수 있어요.</AlertDescription>
    </Alert>
  ),
};

export const TitleOnly: Story = {
  name: '제목만',
  args: { tone: 'ok' },
  render: (args) => (
    <Alert {...args} style={{ width: 480 }}>
      <Icon name="check" />
      <AlertTitle>저장했어요</AlertTitle>
    </Alert>
  ),
};

export const WithAction: Story = {
  name: '동작과 함께',
  args: { tone: 'danger' },
  render: (args) => (
    <Alert {...args} style={{ width: 480 }}>
      <Icon name="alertCircle" />
      <AlertTitle>일정이 겹쳐요</AlertTitle>
      <AlertDescription>
        <div style={{ display: 'grid', gap: 10 }}>
          <span>11월 26일 (목) 14:00 "디자인 리뷰"와 "고객 인터뷰"가 같은 시간에 있어요.</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <Button variant="outline" size="sm">
              하나 옮기기
            </Button>
            <Button variant="ghost" size="sm">
              그대로 두기
            </Button>
          </div>
        </div>
      </AlertDescription>
    </Alert>
  ),
};

export const LongText: Story = {
  name: '긴 문장',
  args: { tone: 'info' },
  render: (args) => (
    <Alert {...args} style={{ width: 360 }}>
      <Icon name="info" />
      <AlertTitle>다른 서버로 옮길 데이터를 준비하고 있어요. 작업, 프로젝트, 시간 기록, 휴지통까지 모두 포함돼요</AlertTitle>
      <AlertDescription>
        파일이 준비되면 받을 수 있는 링크를 만들어 드려요. 링크는 한 번만 쓸 수 있고 24시간이 지나면 사라지니, 새 서버에서 바로 가져오기를 눌러
        주세요.
      </AlertDescription>
    </Alert>
  ),
};
