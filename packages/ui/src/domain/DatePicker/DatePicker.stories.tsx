import type { Meta, StoryObj } from '@storybook/react-vite';
import type { ReactNode } from 'react';
import { fn } from 'storybook/test';
import { addDays, isISODate, type ISODate, type ISOTime } from '../../lib/dates';
import { DatePickerPanel, TimePickerPanel, type DatePhrase } from './DatePicker';

/** 2026년 11월 25일 (수): every story uses this day, so they render the same whenever opened. */
const TODAY: ISODate = '2026-11-25';

/** The panels live in a popover in the app; this gives them the same surface. */
function Surface({ children }: { children: ReactNode }) {
  return (
    <div style={{ background: 'var(--surface)', borderRadius: 'var(--radius-lg)', boxShadow: 'var(--shadow-md)', padding: 6 }}>{children}</div>
  );
}

const pad2 = (n: number) => String(n).padStart(2, '0');

/**
 * A small stand-in for the app's phrase parser, enough to try the field here:
 * 오늘 · 내일 · 모레 · "11/28" · "12월 3일" · "3일 후", optionally followed by "오후 3시" or "15:30".
 */
function demoParse(text: string): DatePhrase | null {
  const words = text.trim().split(/\s+/);
  let date: ISODate | null = null;
  let time: ISOTime | null = null;
  let m: RegExpExecArray | null;
  const day = words.shift() ?? '';
  if (day === '오늘') date = TODAY;
  else if (day === '내일') date = addDays(TODAY, 1);
  else if (day === '모레') date = addDays(TODAY, 2);
  else if ((m = /^(\d{1,2})[/.](\d{1,2})$/.exec(day))) date = `2026-${pad2(Number(m[1]))}-${pad2(Number(m[2]))}`;
  else if ((m = /^(\d{1,2})월$/.exec(day))) {
    const month = Number(m[1]);
    const d = /^(\d{1,2})일$/.exec(words.shift() ?? '');
    if (d) date = `2026-${pad2(month)}-${pad2(Number(d[1]))}`;
  } else if ((m = /^(\d{1,2})일$/.exec(day)) && words[0] === '후') {
    words.shift();
    date = addDays(TODAY, Number(m[1]));
  }
  if (!date || !isISODate(date)) return null;
  const rest = words.join(' ');
  if ((m = /^(오전|오후)\s?(\d{1,2})시(?:\s?(반|(\d{1,2})분))?$/.exec(rest))) {
    const h = (Number(m[2]) % 12) + (m[1] === '오후' ? 12 : 0);
    time = `${pad2(h)}:${m[3] === '반' ? '30' : pad2(Number(m[4] ?? 0))}`;
  } else if ((m = /^(\d{1,2}):(\d{2})$/.exec(rest))) time = `${pad2(Number(m[1]))}:${m[2]}`;
  else if (rest) return null;
  return { date, time };
}

const meta = {
  title: '작업 화면/DatePicker',
  component: DatePickerPanel,
  args: { value: null, today: TODAY, onPick: fn(), parse: demoParse },
  decorators: [
    (Story) => (
      <Surface>
        <Story />
      </Surface>
    ),
  ],
  parameters: {
    docs: {
      description: {
        component:
          '작업의 시작일·마감일을 고르는 팝오버 패널. 위에서부터 문장 입력("다음 주 금요일", "내일 오후 3시"), 빠른 선택(오늘 · 내일 · 이번 주말 · 다음 주), 달력이 있습니다. 오늘이 언제인지는 `today`로, 문장을 날짜로 읽는 방법은 `parse`로 앱이 넘겨줍니다(이 스토리는 간단한 예시 파서를 씁니다). 시각은 `TimePickerPanel`을 따로 띄워 고릅니다. 날짜 범위 필터처럼 두 날짜를 한 번에 고르는 곳에는 맞지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof DatePickerPanel>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Empty: Story = {
  name: '날짜 없음',
};

export const WithValue: Story = {
  name: '고른 날짜',
  args: { value: '2026-11-27' },
};

export const TypedWithTime: Story = {
  name: '문장 입력: 날짜와 시각',
  parameters: {
    docs: { description: { story: '"내일 오후 3시"처럼 시각까지 말하면 알아들은 날짜와 시각이 입력칸 오른쪽에 나오고, Enter나 그 버튼으로 둘 다 정합니다.' } },
  },
  play: async ({ canvas, userEvent }) => {
    await userEvent.type(canvas.getByLabelText(/날짜 입력/), '내일 오후 3시');
  },
};

export const TypedUnknown: Story = {
  name: '문장 입력: 못 알아들음',
  play: async ({ canvas, userEvent }) => {
    await userEvent.type(canvas.getByLabelText(/날짜 입력/), '언젠가');
  },
};

export const Range: Story = {
  name: '기간 (시작 → 마감)',
  parameters: { docs: { description: { story: '시작일부터 마감일까지를 띠로 보여 줍니다. 마감일을 고르는 중이라 마감일이 선택돼 있습니다.' } } },
  args: { value: '2026-12-04', rangeStart: '2026-11-30', rangeEnd: '2026-12-04' },
};

export const WithMin: Story = {
  name: '시작일 이후만',
  parameters: { docs: { description: { story: '마감일은 시작일보다 앞설 수 없어서 `min` 이전 날짜는 고를 수 없습니다.' } } },
  args: { value: null, min: '2026-11-28' },
};

export const OtherMonth: Story = {
  name: '다른 달에 있는 날짜',
  parameters: { docs: { description: { story: '고른 날짜가 다른 달이면 그 달로 열리고, "이번 달" 버튼으로 돌아올 수 있습니다.' } } },
  args: { value: '2027-01-08' },
};

export const NotClearable: Story = {
  name: '지우기 없음',
  parameters: { docs: { description: { story: '미루기 메뉴처럼 날짜를 꼭 정해야 하는 곳에서는 `clearable={false}`로 "날짜 지우기"를 숨깁니다.' } } },
  args: { value: '2026-11-26', clearable: false },
};

export const WithoutParser: Story = {
  name: '문장 입력 없이',
  parameters: { docs: { description: { story: '`parse`를 넘기지 않으면 문장 입력칸 없이 빠른 선택과 달력만 나옵니다.' } } },
  args: { value: '2026-11-26', parse: undefined },
};

export const Time: StoryObj<typeof TimePickerPanel> = {
  name: '시각 (TimePickerPanel)',
  render: (args) => <TimePickerPanel {...args} />,
  args: { value: null, onPick: fn(), nowMinutes: 14 * 60 + 20 },
  parameters: {
    docs: {
      description: {
        story: '시각을 직접 입력하거나(오전/오후 · 시 : 분, ↑↓로 조절, Enter로 적용) 30분 단위 목록에서 고릅니다. 값이 없으면 다가오는 정각(여기서는 오후 3:00)에서 열립니다.',
      },
    },
  },
};

export const TimeWithValue: StoryObj<typeof TimePickerPanel> = {
  name: '시각: 고른 값',
  render: (args) => <TimePickerPanel {...args} />,
  args: { value: '10:45', onPick: fn(), nowMinutes: 14 * 60 + 20 },
};

export const TimeAfterStart: StoryObj<typeof TimePickerPanel> = {
  name: '시각: 시작 이후 (같은 날)',
  render: (args) => <TimePickerPanel {...args} />,
  args: { value: '15:30', min: '14:00', onPick: fn(), nowMinutes: 11 * 60 },
  parameters: {
    docs: { description: { story: '시작과 마감이 같은 날이면 시작 시각(`min`) 이전은 고를 수 없고, 목록마다 시작부터 걸리는 시간이 붙습니다.' } },
  },
};
