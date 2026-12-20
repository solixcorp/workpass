import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { CodeBlock, CopyField } from './CodeBlock';

const meta = {
  title: '작업 화면/CodeBlock',
  component: CodeBlock,
  args: {
    children: 'claude mcp add --transport http obelisk https://obelisk.example.com/mcp',
    onCopy: fn(),
  },
  decorators: [
    (Story) => (
      <div style={{ width: 520 }}>
        <Story />
      </div>
    ),
  ],
  parameters: {
    docs: {
      description: {
        component:
          '설정 화면에서 그대로 복사해 쓰는 명령어나 설정을 보여 주는 블록입니다. 모서리 버튼을 누르면 클립보드에 넣고 잠깐 체크 표시로 바뀌며, `onCopy`로 알려 줍니다(토스트에 연결하세요). 한 줄짜리 링크나 토큰은 `CopyField`를 쓰세요. 문법 강조가 필요한 긴 코드에는 맞지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof CodeBlock>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Command: Story = { name: '명령어 한 줄' };

export const Config: Story = {
  name: '여러 줄 설정',
  args: {
    children: `{
  "mcpServers": {
    "obelisk": {
      "url": "https://obelisk.example.com/mcp",
      "headers": { "Authorization": "Bearer obk_live_••••••••" }
    }
  }
}`,
  },
};

export const LongLine: Story = {
  name: '긴 줄 (줄바꿈)',
  args: {
    children:
      'curl -X POST https://obelisk.example.com/api/webhooks/test -H "Content-Type: application/json" -d \'{"event":"task.completed","task":{"number":14,"title":"디자인 시안"}}\'',
  },
};

export const Field: Story = {
  name: 'CopyField',
  render: (args) => (
    <div style={{ display: 'grid', gap: 12 }}>
      <CopyField value="https://obelisk.example.com/invite/7f3k-q9za-m2wd" label="초대 링크" onCopy={args.onCopy} />
      <CopyField
        value="https://obelisk.example.com/api/webhooks/in/wh_2c8d1e0b9f4a47c6a1e5d3b7f8091a2c"
        label="웹훅 주소"
        onCopy={args.onCopy}
      />
    </div>
  ),
};
