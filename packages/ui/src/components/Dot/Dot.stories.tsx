import type { Meta, StoryObj } from '@storybook/react-vite';
import { Dot, PROJECT_COLORS } from './Dot';

const label = { fontSize: 'var(--fs-xs)', color: 'var(--text-3)' } as const;

const meta = {
  title: '컴포넌트/Dot',
  component: Dot,
  args: { tone: 'danger' },
  argTypes: {
    tone: { control: 'inline-radio', options: [undefined, 'danger', 'warn', 'ok', 'info', 'muted'] },
    project: { control: 'select', options: [undefined, ...PROJECT_COLORS] },
    color: { control: 'color' },
  },
  parameters: {
    docs: {
      description: {
        component:
          '8px 표시. `tone`을 주면 상태를 뜻하는 원, `project`나 `color`를 주면 프로젝트를 알아보게 하는 작은 둥근 사각형이 됩니다(사이드바와 같은 모양). 글자 옆에 붙여 쓰고, 혼자서 뜻을 전달하지 않게 합니다. Badge 안에 점을 넣어 "점 + 알약" 칩을 만들지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Dot>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Tones: Story = {
  name: '상태 톤',
  render: () => (
    <div style={{ display: 'flex', gap: 20, alignItems: 'center' }}>
      {(['danger', 'warn', 'ok', 'info', 'muted'] as const).map((tone) => (
        <span key={tone} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Dot tone={tone} />
          <span style={label}>{tone}</span>
        </span>
      ))}
    </div>
  ),
};

export const ProjectColors: Story = {
  name: '프로젝트 색 10가지',
  render: () => (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, auto)', gap: '12px 24px' }}>
      {PROJECT_COLORS.map((c) => (
        <span key={c} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Dot project={c} />
          <span style={label}>{c}</span>
        </span>
      ))}
    </div>
  ),
};

export const CustomColor: Story = {
  name: '임의 색',
  args: { tone: undefined, color: 'var(--text-2)' },
  parameters: {
    docs: { description: { story: '프로젝트 색이 아닌 값이 꼭 필요할 때만 `color`를 씁니다. 가능하면 토큰을 넘겨요.' } },
  },
};

export const InSidebar: Story = {
  name: '프로젝트 목록 안에서',
  render: () => (
    <div style={{ width: 240, display: 'grid', gap: 2, fontSize: 'var(--fs-base)' }}>
      {[
        { name: '제품 런칭', color: 'blue', count: 12 },
        { name: '고객 인터뷰', color: 'green', count: 4 },
        { name: '채용', color: 'amber', count: 7 },
        { name: '사무실 이전', color: 'slate', count: 0 },
      ].map((p) => (
        <div key={p.name} style={{ display: 'flex', alignItems: 'center', gap: 10, height: 30, padding: '0 10px' }}>
          <Dot project={p.color} />
          <span style={{ flex: 1 }}>{p.name}</span>
          {p.count > 0 && <span style={label}>{p.count}</span>}
        </div>
      ))}
    </div>
  ),
};

export const StatusLine: Story = {
  name: '상태 줄 안에서',
  render: () => (
    <div style={{ display: 'grid', gap: 8, fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        <Dot tone="danger" /> 마감 지남 2개
      </span>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        <Dot tone="warn" /> 여유 없음 1개
      </span>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        <Dot tone="ok" /> 일정 안 9개
      </span>
    </div>
  ),
};
