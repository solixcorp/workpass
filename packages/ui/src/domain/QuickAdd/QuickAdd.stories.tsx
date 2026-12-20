import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import {
  QuickAddChip,
  QuickAddChips,
  QuickAddComposer,
  QuickAddDefaultChip,
  QuickAddField,
  QuickAddJevRow,
  QuickAddOddsChip,
  QuickAddSyntaxHelp,
  type QuickAddChipData,
  type QuickAddFieldProps,
  type QuickAddJevKind,
  type QuickAddJevOffer,
  type QuickAddOdds,
  type QuickAddVariant,
} from './QuickAdd';

/* The app parses the line; these stories hand the parts what the parser would produce on a fixed
   day (수요일 2026-11-25), so typing in a story changes the text but not the chips. */

type DemoProps = QuickAddFieldProps & {
  variant?: QuickAddVariant;
  chips?: QuickAddChipData[];
  defaultDate?: string | null;
  odds?: QuickAddOdds | null;
  jevOffers?: QuickAddJevOffer[];
  jevThinking?: boolean;
  onDismiss?: (chip: QuickAddChipData, index: number) => void;
  onOddsClick?: () => void;
  onJevToggle?: (kind: QuickAddJevKind) => void;
};

/** How the app assembles the parts, with local state standing in for the container. */
function Demo({
  variant = 'inline',
  chips: initialChips = [],
  defaultDate,
  odds,
  jevOffers = [],
  jevThinking = false,
  onDismiss,
  onOddsClick,
  onJevToggle,
  value: initialValue,
  onChange,
  helpOpen: initialHelpOpen = false,
  onHelpToggle,
  onFocus,
  onBlur,
  ...field
}: DemoProps) {
  const [value, setValue] = useState(initialValue);
  const [focused, setFocused] = useState(false);
  const [helpOpen, setHelpOpen] = useState(initialHelpOpen);
  const [chips, setChips] = useState(initialChips);
  const [offers, setOffers] = useState(jevOffers);
  const isModal = variant === 'modal';
  const typing = !!value.trim();

  return (
    <QuickAddComposer variant={variant} active={focused || !!value}>
      <QuickAddField
        {...field}
        value={value}
        onChange={(v) => {
          setValue(v);
          onChange(v);
        }}
        helpOpen={helpOpen}
        onHelpToggle={
          isModal
            ? undefined
            : () => {
                setHelpOpen((o) => !o);
                onHelpToggle?.();
              }
        }
        onFocus={(e) => {
          setFocused(true);
          onFocus?.(e);
        }}
        onBlur={(e) => {
          setFocused(false);
          onBlur?.(e);
        }}
      />
      {typing && (chips.length > 0 || defaultDate || odds) && (
        <QuickAddChips
          chips={chips}
          onDismiss={(c, i) => {
            setChips((all) => all.filter((_, j) => j !== i));
            onDismiss?.(c, i);
          }}
          defaultDate={defaultDate}
          odds={odds}
          onOddsClick={onOddsClick}
        />
      )}
      {typing && (offers.length > 0 || jevThinking) && (
        <QuickAddJevRow
          offers={offers}
          thinking={jevThinking}
          onToggle={(kind) => {
            setOffers((all) => all.map((o) => (o.kind === kind ? { ...o, on: !o.on } : o)));
            onJevToggle?.(kind);
          }}
        />
      )}
      {(isModal || helpOpen) && <QuickAddSyntaxHelp onClose={isModal ? undefined : () => setHelpOpen(false)} />}
    </QuickAddComposer>
  );
}

const meta = {
  title: '작업 화면/QuickAdd',
  component: QuickAddField,
  subcomponents: { QuickAddComposer, QuickAddChips, QuickAddChip, QuickAddDefaultChip, QuickAddOddsChip, QuickAddJevRow, QuickAddSyntaxHelp },
  args: {
    value: '',
    onChange: fn(),
    onSubmit: fn(),
    onHelpToggle: fn(),
    onFocus: fn(),
    onBlur: fn(),
    onDismiss: fn(),
    onOddsClick: fn(),
    onJevToggle: fn(),
  },
  argTypes: {
    variant: { control: 'inline-radio', options: ['inline', 'modal'] },
    onKeyDown: { control: false },
  },
  // Remount when a control changes, since the demo keeps its own copy of the text and chips.
  render: (args) => <Demo key={JSON.stringify(args)} {...args} />,
  decorators: [
    (Story) => (
      <div style={{ width: 640, maxWidth: 'calc(100vw - 32px)' }}>
        <Story />
      </div>
    ),
  ],
  parameters: {
    layout: 'padded',
    docs: {
      description: {
        component:
          '목록 위와 새 작업 창의 한 줄 입력. "내일 오후 3시 #업무 !높음"처럼 적으면 읽어낸 결과를 칩으로 보여주고, 칩을 누르면 그 부분의 인식을 취소합니다. ' +
          '이 부품들은 그리기만 합니다: 문장 해석, Jev 제안, 완료 확률은 앱이 계산해서 다듬은 라벨과 톤을 props로 넘깁니다. ' +
          '`QuickAddComposer` 안에 `QuickAddField`, `QuickAddChips`, `QuickAddJevRow`, `QuickAddSyntaxHelp` 순서로 둡니다. ' +
          '여러 칸을 받는 폼에는 쓰지 말고 `Input`과 `Field`를 쓰세요.',
      },
    },
  },
} satisfies Meta<DemoProps>;

export default meta;
type Story = StoryObj<typeof meta>;

const LAUNCH: QuickAddChipData = { kind: 'project', label: '제품 런칭', tone: 'outline', projectColor: 'blue' };

export const Empty: Story = {
  name: '빈 입력',
};

export const Parsed: Story = {
  name: '입력 중',
  args: {
    value: '내일 오후 3시 디자인 리뷰 #제품런칭 !높음',
    chips: [
      { kind: 'date', label: '내일 · 11/26', tone: 'info' },
      { kind: 'time', label: '오후 3:00', tone: 'info' },
      LAUNCH,
      { kind: 'priority', label: '우선순위 높음', tone: 'danger' },
    ],
    odds: { percent: '86%', tone: 'ok', harmed: 0, estimated: true },
  },
};

export const NewProject: Story = {
  name: '새 프로젝트',
  args: {
    value: '보도자료 초안 모레 #홍보 ~2시간',
    chips: [
      { kind: 'date', label: '모레 · 11/27', tone: 'info' },
      { kind: 'project', label: '새 프로젝트 “홍보”', tone: 'outline' },
      { kind: 'estimate', label: '2시간 걸림', tone: 'secondary' },
    ],
  },
};

export const AllKinds: Story = {
  name: '인식 종류',
  args: {
    value: '분기 결산 회의 11/30~12/2 10시~11시 #재무 !보통 ~1h30m @고정',
    chips: [
      { kind: 'date', label: '월요일 → 12월 2일 (수)', tone: 'info' },
      { kind: 'time', label: '오전 10:00 – 11:00', tone: 'info' },
      { kind: 'project', label: '재무', tone: 'outline', projectColor: 'green' },
      { kind: 'priority', label: '우선순위 보통', tone: 'warn' },
      { kind: 'estimate', label: '1시간 30분 걸림', tone: 'secondary' },
      { kind: 'fixed', label: '고정 일정', tone: 'outline' },
    ],
  },
};

export const DefaultDate: Story = {
  name: '기본 날짜',
  args: {
    value: '견적서 보내기 !높음',
    placeholder: '오늘 할 일 추가 (예: 견적서 보내기 !높음)',
    chips: [{ kind: 'priority', label: '우선순위 높음', tone: 'danger' }],
    defaultDate: '오늘',
  },
};

export const OddsTones: Story = {
  name: '완료 확률',
  render: (args) => (
    <div style={{ display: 'grid', gap: 4 }}>
      <QuickAddChips
        chips={[{ kind: 'date', label: '월요일', tone: 'info' }]}
        odds={{ percent: '86%', tone: 'ok', harmed: 0, estimated: true }}
        onOddsClick={args.onOddsClick}
      />
      <QuickAddChips
        chips={[{ kind: 'date', label: '모레 · 11/27', tone: 'info' }]}
        odds={{ percent: '64%', tone: 'warn', harmed: 0, estimated: false }}
        onOddsClick={args.onOddsClick}
      />
      <QuickAddChips
        chips={[{ kind: 'date', label: '내일 · 11/26', tone: 'info' }]}
        odds={{ percent: '31%', tone: 'danger', harmed: 2, estimated: true }}
        onOddsClick={args.onOddsClick}
      />
    </div>
  ),
};

export const JevThinking: Story = {
  name: 'Jev가 읽는 중',
  args: { value: '분기 보고서 정리', jevThinking: true },
};

export const JevOffers: Story = {
  name: 'Jev 제안',
  args: {
    value: '디자인 시안 피드백 정리 모레',
    chips: [{ kind: 'date', label: '모레 · 11/27', tone: 'info' }],
    jevOffers: [
      { kind: 'project', label: '제품 런칭', confidence: 0.82, on: false, projectColor: 'blue' },
      { kind: 'priority', label: '우선순위 보통', confidence: 0.71, on: true },
      { kind: 'fixed', label: '고정 일정', confidence: 0.88, on: false },
    ],
  },
};

export const Busy: Story = {
  name: '추가하는 중',
  args: {
    value: '디자인 시안 내일 #제품런칭',
    busy: true,
    chips: [{ kind: 'date', label: '내일 · 11/26', tone: 'info' }, LAUNCH],
  },
};

export const NoTitle: Story = {
  name: '제목 없음',
  args: {
    value: '내일 #제품런칭',
    canSubmit: false,
    chips: [{ kind: 'date', label: '내일 · 11/26', tone: 'info' }, LAUNCH],
  },
};

export const HelpOpen: Story = {
  name: '입력 도움말',
  args: { helpOpen: true },
};

export const InModal: Story = {
  name: '새 작업 창',
  args: { variant: 'modal' },
};

export const LongText: Story = {
  name: '긴 문장',
  args: {
    value: '다음 분기 제품 런칭 일정과 마케팅 예산을 정리해서 이사회 보고용 요약 문서 만들기 모레 #제품런칭',
    chips: [{ kind: 'date', label: '모레 · 11/27', tone: 'info' }, LAUNCH],
    odds: { percent: '58%', tone: 'warn', harmed: 1, estimated: false },
  },
};
