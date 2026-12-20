import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Button, IconButton, TextLink } from './Button';

const meta = {
  title: '컴포넌트/Button',
  component: Button,
  args: { children: '저장', onClick: fn() },
  argTypes: {
    variant: { control: 'inline-radio', options: ['primary', 'secondary', 'outline', 'ghost', 'danger', 'dangerGhost', 'link', 'plain'] },
    size: { control: 'inline-radio', options: ['xs', 'sm', 'md', 'lg'] },
  },
  parameters: {
    docs: {
      description: {
        component:
          '알약 모양 버튼. 화면마다 주요 동작은 `primary` 하나만 두고, 나머지는 `outline`이나 `ghost`로 둡니다. 기본 `type`은 `button`이라 폼 제출 버튼에는 `type="submit"`을 줘야 합니다.',
      },
    },
  },
} satisfies Meta<typeof Button>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Primary: Story = {};

export const Variants: Story = {
  render: (args) => (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
      <Button {...args} variant="primary">
        저장
      </Button>
      <Button {...args} variant="secondary">
        보조
      </Button>
      <Button {...args} variant="outline">
        취소
      </Button>
      <Button {...args} variant="ghost">
        더 보기
      </Button>
      <Button {...args} variant="danger">
        삭제
      </Button>
      <Button {...args} variant="dangerGhost">
        휴지통으로
      </Button>
      <Button {...args} variant="link">
        파급 예측 열기
      </Button>
    </div>
  ),
};

export const Sizes: Story = {
  render: (args) => (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
      {(['xs', 'sm', 'md', 'lg'] as const).map((size) => (
        <Button key={size} {...args} variant="outline" size={size}>
          {size}
        </Button>
      ))}
    </div>
  ),
};

export const WithIconAndKey: Story = {
  name: '아이콘과 단축키',
  render: (args) => (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
      <Button {...args}>
        <Icon name="plus" /> 새 작업 <kbd>N</kbd>
      </Button>
      <Button {...args} variant="outline" size="sm">
        <Icon name="postpone" size={14} /> 하루 미루기
      </Button>
      <Button {...args} variant="outline" icon aria-label="더 보기">
        <Icon name="more" />
      </Button>
    </div>
  ),
};

export const Disabled: Story = { args: { disabled: true } };

export const AsLink: Story = {
  name: '링크로 (asChild)',
  render: () => (
    <Button asChild variant="outline" size="sm">
      <a href="#upcoming">예정 보기</a>
    </Button>
  ),
};

export const IconButtons: Story = {
  name: 'IconButton',
  render: () => (
    <div style={{ display: 'flex', gap: 4 }}>
      <IconButton aria-label="설정">
        <Icon name="settings" />
      </IconButton>
      <IconButton aria-label="더 보기" active>
        <Icon name="more" />
      </IconButton>
      <IconButton aria-label="닫기" disabled>
        <Icon name="x" />
      </IconButton>
    </div>
  ),
};

export const TextLinks: Story = {
  name: 'TextLink',
  render: () => (
    <p style={{ color: 'var(--text-2)' }}>
      업데이트 내용은 <TextLink href="#notes">릴리스 노트</TextLink>에서 볼 수 있어요.
    </p>
  ),
};
