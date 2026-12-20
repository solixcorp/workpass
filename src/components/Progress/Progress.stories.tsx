import type { Meta, StoryObj } from '@storybook/react-vite';
import { Progress } from './Progress';

const row = { display: 'grid', gap: 6, width: 320 } as const;
const meta2 = { display: 'flex', justifyContent: 'space-between', fontSize: 'var(--fs-sm)', color: 'var(--text-2)' } as const;

const meta = {
  title: '컴포넌트/Progress',
  component: Progress,
  args: { value: 18, max: 30, label: '제품 런칭 진행률' },
  argTypes: {
    value: { control: { type: 'range', min: 0, max: 30, step: 1 } },
    tone: { control: 'inline-radio', options: [undefined, 'ok', 'warn', 'danger', 'info'] },
    size: { control: 'inline-radio', options: ['sm', 'md', 'lg'] },
  },
  decorators: [(Story) => <div style={{ width: 320 }}>{Story()}</div>],
  parameters: {
    docs: {
      description: {
        component:
          '얇은 진행 막대(`role="progressbar"`). 끝난 작업 수나 쓴 시간처럼 끝이 정해진 양에 씁니다. 기본은 잉크색이고, 톤은 뜻이 있을 때만 줍니다(예상보다 늦으면 `warn`, 넘치면 `danger`). 막대만으로는 숫자를 알 수 없으니 옆에 "18 / 30" 같은 글자를 함께 두고, `label`로 이름을 줍니다. 끝을 모르는 기다림에는 Spinner를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Progress>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Values: Story = {
  name: '값',
  render: () => (
    <div style={{ display: 'grid', gap: 20 }}>
      {[
        { v: 0, t: '시작 전' },
        { v: 11, t: '11 / 30' },
        { v: 30, t: '모두 끝남' },
      ].map(({ v, t }) => (
        <div key={v} style={row}>
          <div style={meta2}>
            <span>제품 런칭</span>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>{t}</span>
          </div>
          <Progress value={v} max={30} label="제품 런칭 진행률" />
        </div>
      ))}
    </div>
  ),
};

export const Tones: Story = {
  name: '톤',
  render: () => (
    <div style={{ display: 'grid', gap: 20 }}>
      {(
        [
          { tone: undefined, label: '기본', value: 60, text: '6시간 / 10시간' },
          { tone: 'info', label: 'info · 진행 중', value: 40, text: '4 / 10' },
          { tone: 'ok', label: 'ok · 예상 안', value: 75, text: '3시간 / 4시간' },
          { tone: 'warn', label: 'warn · 예상에 가까움', value: 95, text: '3.8시간 / 4시간' },
          { tone: 'danger', label: 'danger · 예상을 넘김', value: 100, text: '5.5시간 / 4시간' },
        ] as const
      ).map((r) => (
        <div key={r.label} style={row}>
          <div style={meta2}>
            <span>{r.label}</span>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>{r.text}</span>
          </div>
          <Progress value={r.value} tone={r.tone} label={r.label} />
        </div>
      ))}
    </div>
  ),
};

export const Sizes: Story = {
  name: '굵기',
  render: () => (
    <div style={{ display: 'grid', gap: 16 }}>
      {(['sm', 'md', 'lg'] as const).map((size) => (
        <div key={size} style={row}>
          <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{size}</span>
          <Progress value={18} max={30} size={size} label={`진행률 ${size}`} />
        </div>
      ))}
    </div>
  ),
};
