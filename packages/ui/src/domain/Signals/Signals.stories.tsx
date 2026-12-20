import type { Meta, StoryObj } from '@storybook/react-vite';
import type { ReactNode } from 'react';
import { Icon } from '../../icons/Icon';
import { Confidence, JevMark, OddsBadge, PriorityPill } from './Signals';

const meta = {
  title: '작업 화면/Signals',
  component: OddsBadge,
  args: { odds: { onTime: 0.72, p85: '11/28 (토)' }, compact: false },
  parameters: {
    docs: {
      description: {
        component:
          '작업 옆에 붙는 작은 신호들입니다. `OddsBadge`는 마감까지 끝낼 확률(80% 이상 ok, 50% 이상 warn, 그 아래 danger), `PriorityPill`은 우선순위 0–3을 깃발과 글자로, `JevMark`와 `Confidence`는 Jev 제안의 표시와 확신도를 보여 줍니다. 확률이 없으면 `OddsBadge`는 아무것도 그리지 않습니다. 상태(진행 중, 완료)를 나타내는 데는 쓰지 말고 `Badge`를 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof OddsBadge>;

export default meta;
type Story = StoryObj<typeof meta>;

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
      <span style={{ width: 96, fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{label}</span>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>{children}</div>
    </div>
  );
}

export const Odds: Story = { name: 'OddsBadge' };

export const OddsTones: Story = {
  name: 'OddsBadge · 모든 톤',
  render: () => (
    <div style={{ display: 'grid', gap: 10 }}>
      <Row label="ok (80% 이상)">
        <OddsBadge odds={{ onTime: 0.91, p85: '11/26 (목)' }} />
        <OddsBadge odds={{ onTime: 0.91, p85: '11/26 (목)' }} compact />
      </Row>
      <Row label="warn (50% 이상)">
        <OddsBadge odds={{ onTime: 0.64, p85: '12/2 (수)' }} />
        <OddsBadge odds={{ onTime: 0.64, p85: '12/2 (수)' }} compact />
      </Row>
      <Row label="danger">
        <OddsBadge odds={{ onTime: 0.18, p85: '12/14 (월)' }} />
        <OddsBadge odds={{ onTime: 0.18, p85: '12/14 (월)' }} compact />
      </Row>
      <Row label="6개월 넘게">
        <OddsBadge odds={{ onTime: 0.02, p85: null }} />
      </Row>
      <Row label="확률 없음">
        <OddsBadge odds={{ onTime: null, p85: '11/30 (월)' }} />
        <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>(아무것도 그리지 않음)</span>
      </Row>
    </div>
  ),
};

export const Priorities: Story = {
  name: 'PriorityPill · 0–3',
  render: () => (
    <div style={{ display: 'grid', gap: 10 }}>
      <Row label="기본">
        <PriorityPill p={0} />
        <PriorityPill p={1} />
        <PriorityPill p={2} />
        <PriorityPill p={3} />
      </Row>
      <Row label="strong">
        <PriorityPill p={0} strong />
        <PriorityPill p={1} strong />
        <PriorityPill p={2} strong />
        <PriorityPill p={3} strong />
      </Row>
      <Row label="바꾸기 제안">
        <PriorityPill p={1} />
        <Icon name="arrowRight" size={12} style={{ color: 'var(--text-3)' }} />
        <PriorityPill p={3} strong />
      </Row>
    </div>
  ),
};

export const Jev: Story = {
  name: 'JevMark · Confidence',
  render: () => (
    <div style={{ display: 'grid', gap: 10 }}>
      <Row label="JevMark">
        <JevMark size="sm" />
        <JevMark />
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--fs-sm)' }}>
          <JevMark size="sm" /> Jev 우선순위 제안
        </span>
      </Row>
      <Row label="확신도">
        <Confidence value={0.42} />
        <Confidence value={0.67} />
        <Confidence value={0.86} />
        <Confidence value={1} />
      </Row>
      <Row label="sure 직접 지정">
        <Confidence value={0.7} sure />
        <Confidence value={0.9} sure={false} />
      </Row>
    </div>
  ),
};

export const InARow: Story = {
  name: '작업 한 줄에서',
  render: () => (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 12,
        width: 560,
        padding: '8px 12px',
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius)',
        fontSize: 'var(--fs-base)',
      }}
    >
      <span style={{ color: 'var(--text-3)', fontSize: 'var(--fs-xs)' }}>#14</span>
      <span style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        디자인 시안 최종 검토와 개발 전달용 가이드 정리
      </span>
      <PriorityPill p={2} />
      <OddsBadge odds={{ onTime: 0.58, p85: '11/30 (월)' }} compact />
      <Confidence value={0.81} />
    </div>
  ),
};
