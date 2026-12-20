import type { Meta, StoryObj } from '@storybook/react-vite';
import { WorkspaceMark } from './WorkspaceMark';

/** A stand-in organization photo, inline so the story needs no network. */
const ORG_PHOTO = `data:image/svg+xml;utf8,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#2f6f5e"/><circle cx="32" cy="27" r="11" fill="#f3efe6"/><rect x="14" y="42" width="36" height="8" rx="4" fill="#f3efe6"/></svg>',
)}`;

const SIZES = ['sm', 'md', 'lg', 'xl'] as const;

const meta = {
  title: '작업 화면/WorkspaceMark',
  component: WorkspaceMark,
  args: { kind: 'org', name: '에이컴퍼니', size: 'md' },
  argTypes: {
    kind: { control: 'inline-radio', options: ['personal', 'org', 'all'] },
    size: { control: 'inline-radio', options: SIZES },
  },
  parameters: {
    docs: {
      description: {
        component:
          '공간을 나타내는 둥근 표시입니다. 개인 공간은 Obelisk 로고를 채운 원에, 조직은 사진이나 이름 첫 글자를 테두리 원에, 모아보기는 격자 아이콘으로 그립니다. 사진을 불러오지 못하면 첫 글자로 돌아갑니다. 사람을 나타낼 때는 `Avatar`를 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof WorkspaceMark>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Organization: Story = { name: '조직 (첫 글자)' };

export const Kinds: Story = {
  name: '종류',
  render: () => (
    <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
      <WorkspaceMark kind="personal" />
      <WorkspaceMark kind="org" name="디자인 스튜디오" />
      <WorkspaceMark kind="org" name="에이컴퍼니" photoUrl={ORG_PHOTO} />
      <WorkspaceMark kind="all" />
    </div>
  ),
};

export const Sizes: Story = {
  name: '크기',
  render: () => (
    <div style={{ display: 'grid', gap: 16 }}>
      {(['personal', 'org', 'photo', 'all'] as const).map((k) => (
        <div key={k} style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
          {SIZES.map((size) =>
            k === 'photo' ? (
              <WorkspaceMark key={size} kind="org" name="에이컴퍼니" photoUrl={ORG_PHOTO} size={size} />
            ) : (
              <WorkspaceMark key={size} kind={k} name="제품 런칭 팀" size={size} />
            ),
          )}
        </div>
      ))}
    </div>
  ),
};

export const BrokenPhoto: Story = {
  name: '사진을 못 불러올 때',
  args: { kind: 'org', name: 'obelisk 운영팀', photoUrl: 'data:image/png;base64,AAAA', size: 'lg' },
};

export const InAList: Story = {
  name: '공간 목록에서',
  render: () => (
    <div style={{ display: 'grid', gap: 4, width: 280 }}>
      {[
        { kind: 'personal' as const, name: '개인 공간', meta: '나만 보는 공간' },
        { kind: 'org' as const, name: '에이컴퍼니', meta: '소유자 · 멤버 12명', photoUrl: ORG_PHOTO },
        { kind: 'org' as const, name: '디자인 스튜디오', meta: '관리자 · 멤버 4명' },
      ].map((w) => (
        <div key={w.name} style={{ display: 'flex', alignItems: 'center', gap: 10, minHeight: 44, padding: '6px 10px' }}>
          <WorkspaceMark kind={w.kind} name={w.name} photoUrl={w.photoUrl} size="sm" />
          <span style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            <span style={{ fontSize: 'var(--fs-base)' }}>{w.name}</span>
            <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{w.meta}</span>
          </span>
        </div>
      ))}
    </div>
  ),
};
