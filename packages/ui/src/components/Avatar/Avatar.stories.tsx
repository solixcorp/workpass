import type { Meta, StoryObj } from '@storybook/react-vite';
import { Avatar, AvatarStack } from './Avatar';

/** A stand-in photo (flat SVG), so the story needs no network. */
const photo = (bg: string, fg: string) =>
  `data:image/svg+xml,${encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="${bg}"/><circle cx="32" cy="26" r="11" fill="${fg}"/><path d="M12 64c2-13 10-20 20-20s18 7 20 20Z" fill="${fg}"/></svg>`,
  )}`;

const PHOTO_A = photo('#d9d4cc', '#8a7f72');
const PHOTO_B = photo('#c9d3dc', '#6d7d8c');

const TEAM = [
  { id: 'u1', name: '김하늘', src: PHOTO_A },
  { id: 'u2', name: '이도윤' },
  { id: 'u3', name: '박서연', src: PHOTO_B },
  { id: 'u4', name: '최민준' },
  { id: 'u5', name: '정유나' },
  { id: 'u6', name: '한지호' },
  { id: 'u7', name: 'Alex Kim' },
];

const meta = {
  title: '컴포넌트/Avatar',
  component: Avatar,
  args: { name: '김하늘', size: 'md' },
  argTypes: {
    size: { control: 'inline-radio', options: ['xs', 'sm', 'md', 'lg', 'xl'] },
  },
  parameters: {
    docs: {
      description: {
        component:
          '사람(또는 조직)의 사진. 사진이 없거나 불러오지 못하면 이름 첫 글자를 보여 줍니다. 여러 명은 `AvatarStack`으로 겹쳐 보여 주고, 넘치는 인원은 "+N"으로 줄입니다. 장식용이라 `aria-hidden`이므로, 이름은 옆 글자나 버튼의 `aria-label`로 따로 알려 줘야 합니다. 상태 표시(접속 중 등)에는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Avatar>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Initial: Story = { name: '첫 글자' };

export const Photo: Story = { name: '사진', args: { src: PHOTO_A } };

export const Sizes: Story = {
  name: '크기',
  render: (args) => (
    <div style={{ display: 'flex', gap: 24, alignItems: 'flex-end' }}>
      {(['xs', 'sm', 'md', 'lg', 'xl'] as const).map((size) => (
        <div key={size} style={{ display: 'grid', justifyItems: 'center', gap: 8 }}>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <Avatar {...args} size={size} />
            <Avatar {...args} size={size} src={PHOTO_A} />
          </div>
          <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{size}</span>
        </div>
      ))}
    </div>
  ),
};

export const Fallbacks: Story = {
  name: '사진이 없을 때',
  render: () => (
    <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
      <Avatar name="이도윤" />
      <Avatar name="alex" />
      <Avatar name="이도윤" src="/missing-photo.png" />
      <Avatar name={null} />
    </div>
  ),
  parameters: {
    docs: {
      description: { story: '첫 글자(영문은 대문자), 불러오지 못한 사진은 첫 글자로, 이름도 없으면 "?"를 보여 줘요.' },
    },
  },
};

export const WithName: Story = {
  name: '이름과 함께',
  render: () => (
    <div style={{ display: 'grid', gap: 12 }}>
      {TEAM.slice(0, 3).map((p) => (
        <div key={p.id} style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 'var(--fs-base)' }}>
          <Avatar name={p.name} src={p.src} size="sm" />
          <span>{p.name}</span>
        </div>
      ))}
    </div>
  ),
};

export const Stack: Story = {
  name: 'AvatarStack',
  render: () => (
    <div style={{ display: 'grid', gap: 16 }}>
      {(['xs', 'sm', 'md'] as const).map((size) => (
        <div key={size} style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <span style={{ width: 24, fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{size}</span>
          <AvatarStack people={TEAM.slice(0, 2)} size={size} />
          <AvatarStack people={TEAM.slice(0, 3)} size={size} />
          <AvatarStack people={TEAM} size={size} />
        </div>
      ))}
    </div>
  ),
  parameters: {
    docs: {
      description: {
        story: '`max`(기본 3)를 넘으면 마지막 자리가 "+N"이 돼요. 7명이면 2명과 "+5". 아무도 없으면 아무것도 그리지 않아요.',
      },
    },
  },
};

export const StackInRow: Story = {
  name: '작업 행 안에서',
  render: () => (
    <div
      style={{
        width: 420,
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        padding: '0 12px',
        height: 'var(--control)',
        borderRadius: 'var(--radius)',
        fontSize: 'var(--fs-base)',
      }}
    >
      <span style={{ flex: 1 }}>디자인 시안</span>
      <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>11월 28일 (토)</span>
      <AvatarStack people={TEAM.slice(0, 4)} max={3} size="xs" />
    </div>
  ),
};

export const Labelled: Story = {
  name: '이름 붙이기 (label)',
  render: () => (
    <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
      <Avatar name="김하늘" src={PHOTO_A} label="담당 김하늘" />
      <AvatarStack people={TEAM.slice(0, 4)} label="담당 김하늘, 이도윤, 박서연, 최민준" />
    </div>
  ),
  parameters: {
    docs: {
      description: {
        story: '기본은 스크린 리더에서 숨겨요(옆에 이름이 글자로 있을 때). 사진만 있고 이름이 안 보이는 자리에는 `label`로 누구인지 알려 줍니다.',
      },
    },
  },
};
