import type { Meta, StoryObj } from '@storybook/react-vite';
import { useMemo, useState } from 'react';
import { fn } from 'storybook/test';
import { Button } from '../../components/Button/Button';
import { addDays, diffDays, type ISODate } from '../../lib/dates';
import { applySpan, daySpan } from './geometry';
import {
  Timeline,
  TimelineScale,
  type TimelineDependency,
  type TimelineImpact,
  type TimelineMove,
  type TimelinePreview,
  type TimelineProps,
  type TimelineRow,
} from './Timeline';

const TODAY: ISODate = '2026-11-25';
/** 오후 2:40, for the "now" line at hour scale. */
const NOW = { date: TODAY, minutes: 14 * 60 + 40 };

/** 제품 런칭: some done, one overdue (디자인 시안), one with times, one fixed date (출시), one not dated yet. */
const launchRows: TimelineRow[] = [
  { id: 'plan', number: 1, title: '기획', startDate: '2026-11-09', dueDate: '2026-11-13', done: true, color: 'blue' },
  { id: 'design', number: 2, title: '디자인 시안', startDate: '2026-11-16', dueDate: '2026-11-24', color: 'blue' },
  {
    id: 'review',
    number: 3,
    title: '디자인 리뷰 미팅',
    startDate: TODAY,
    dueDate: TODAY,
    startTime: '14:00',
    dueTime: '15:30',
    color: 'blue',
  },
  { id: 'api', number: 4, title: 'API 개발', startDate: '2026-11-23', dueDate: '2026-12-04', color: 'blue' },
  { id: 'landing', number: 5, title: '랜딩 페이지 문구', startDate: '2026-11-23', dueDate: '2026-11-27', color: 'pink' },
  { id: 'qa', number: 6, title: 'QA', startDate: '2026-12-07', dueDate: '2026-12-11', color: 'blue' },
  { id: 'preorder', number: 7, title: '사전 예약 이벤트', startDate: '2026-12-01', dueDate: '2026-12-05', canceled: true, color: 'pink' },
  { id: 'launch', number: 8, title: '출시', startDate: null, dueDate: '2026-12-15', fixed: true, color: 'blue' },
  { id: 'notice', number: 9, title: '출시 공지 발송', startDate: null, dueDate: '2026-12-15', dueTime: '10:00', color: 'pink' },
  { id: 'press', number: 10, title: '보도자료 작성', startDate: null, dueDate: null, color: 'pink' },
];

const launchDeps: TimelineDependency[] = [
  { taskId: 'design', dependsOnId: 'plan' },
  { taskId: 'review', dependsOnId: 'design' },
  { taskId: 'api', dependsOnId: 'plan' },
  // Started before the design was done: drawn as a broken (red, dashed) arrow.
  { taskId: 'landing', dependsOnId: 'design' },
  { taskId: 'qa', dependsOnId: 'api' },
  { taskId: 'qa', dependsOnId: 'design' },
  { taskId: 'launch', dependsOnId: 'qa' },
  { taskId: 'notice', dependsOnId: 'launch' },
];

/**
 * A stand-in for the app's delay model, so a drag shows its ripple here: successors that would start
 * before their blocker ends are pushed by the difference; a fixed one is a conflict instead.
 */
function rippleFor(rows: readonly TimelineRow[], deps: readonly TimelineDependency[]) {
  return (moves: TimelineMove[]): TimelinePreview => {
    const byId = new Map(rows.map((r) => [r.id, r]));
    const ends = new Map<string, ISODate>();
    const impacts: TimelineImpact[] = [];
    const queue: string[] = [];
    for (const m of moves) {
      const sp = daySpan(m.next);
      if (!sp) continue;
      ends.set(m.taskId, sp.e);
      impacts.push({ taskId: m.taskId, kind: 'root', shiftDays: 0, overrunDays: 0, to: m.next });
      queue.push(m.taskId);
    }
    while (queue.length) {
      const id = queue.shift()!;
      const end = ends.get(id)!;
      for (const d of deps) {
        if (d.dependsOnId !== id || ends.has(d.taskId)) continue;
        const t = byId.get(d.taskId);
        const sp = t && daySpan(t);
        if (!t || !sp || t.done || t.canceled) continue;
        const over = diffDays(end, sp.s);
        if (over <= 0) continue;
        if (t.fixed) {
          impacts.push({ taskId: t.id, kind: 'conflict', shiftDays: 0, overrunDays: over, to: t });
          continue;
        }
        const to = { startDate: t.startDate && addDays(t.startDate, over), dueDate: t.dueDate && addDays(t.dueDate, over) };
        impacts.push({ taskId: t.id, kind: 'shifted', shiftDays: over, overrunDays: 0, to });
        ends.set(t.id, addDays(sp.e, over));
        queue.push(t.id);
      }
    }
    return {
      impacts,
      summary: {
        delayedCount: impacts.filter((i) => i.kind === 'shifted').length,
        conflictCount: impacts.filter((i) => i.kind === 'conflict').length,
      },
    };
  };
}

/** Three projects' worth of work around today, for scrolling and sticky headers. */
function manyRows(): { rows: TimelineRow[]; deps: TimelineDependency[] } {
  const projects = [
    {
      color: 'blue',
      titles: ['요구사항 정리', '경쟁 제품 조사', '정보 구조 설계', '와이어프레임', '디자인 시스템 정리', '결제 화면 시안', '로그인 API', '알림 서버', '관리자 페이지', '데이터 이전 스크립트', '부하 테스트', '접근성 점검'],
    },
    {
      color: 'pink',
      titles: ['출시 메시지 정리', '랜딩 페이지 문구', '소개 영상 콘티', '보도자료 초안', '인플루언서 섭외', 'SNS 일정표', '뉴스레터 발송', '사전 예약 이벤트', '사용 후기 모으기', '광고 소재 제작', '앱스토어 설명', '웨비나 준비'],
    },
    {
      color: 'teal',
      titles: ['모니터링 대시보드', '백업 정책 점검', 'CDN 설정', 'DB 인덱스 정리', '배포 파이프라인 개선', '장애 대응 문서', '로그 보관 기간 조정', '비용 검토', '보안 점검', '인증서 갱신', '스테이징 정리', '캐시 전략'],
    },
  ];
  const rows: TimelineRow[] = [];
  for (let i = 0; i < 36; i++) {
    const p = projects[i % 3]!;
    const start = addDays('2026-11-02', (i * 5) % 45);
    const timed = i % 9 === 4;
    const end = timed ? start : addDays(start, (i * 7) % 8);
    const fixed = i % 11 === 5;
    rows.push({
      id: `t${i + 1}`,
      number: i + 1,
      title: p.titles[Math.floor(i / 3)]!,
      startDate: fixed || i % 6 === 3 ? null : start,
      dueDate: end,
      startTime: timed ? '10:00' : null,
      dueTime: timed ? '12:00' : null,
      done: end < TODAY && i % 4 !== 0,
      fixed,
      color: p.color,
    });
  }
  const deps: TimelineDependency[] = [];
  for (let i = 0; i + 3 < 36; i += 2) deps.push({ taskId: `t${i + 4}`, dependsOnId: `t${i + 1}` });
  return { rows, deps };
}

const many = manyRows();

/** A stand-in for the app's bulk action bar, which takes the legend's place while tasks are picked. */
function PickedBar({ count, onClear }: { count: number; onClear?: () => void }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        padding: '10px 14px',
        borderTop: '1px solid var(--border)',
        fontSize: 'var(--fs-sm)',
        color: 'var(--text)',
      }}
    >
      <span style={{ fontWeight: 500 }}>{count}개 선택됨</span>
      <span style={{ flex: 1 }} />
      <Button variant="outline" size="xs">
        하루 미루기
      </Button>
      <Button variant="outline" size="xs">
        완료
      </Button>
      <Button variant="ghost" size="xs" onClick={onClear}>
        선택 해제
      </Button>
    </div>
  );
}

/** The timeline with its own state: drops move the bars (and push their successors), picks and zoom stick. */
function InteractiveTimeline(args: TimelineProps) {
  const [rows, setRows] = useState<readonly TimelineRow[]>(args.rows);
  const [picked, setPicked] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scale, setScale] = useState<number>(args.defaultScale ?? TimelineScale.default);
  const deps = args.dependencies ?? [];
  const preview = useMemo(() => rippleFor(rows, deps), [rows, deps]);

  return (
    <Timeline
      {...args}
      rows={rows}
      picked={picked}
      selectedId={selectedId}
      scale={scale}
      onScaleChange={(v) => {
        args.onScaleChange?.(v);
        setScale(v);
      }}
      getMovePreview={preview}
      onMove={(moves) => {
        args.onMove?.(moves);
        const { impacts } = preview(moves);
        setRows((rs) =>
          rs.map((r) => {
            const m = moves.find((x) => x.taskId === r.id);
            if (m) return { ...r, ...applySpan(r, m.next) };
            const im = impacts.find((i) => i.taskId === r.id && i.kind === 'shifted');
            return im ? { ...r, ...applySpan(r, im.to) } : r;
          }),
        );
      }}
      onSelectTask={(id, opts) => {
        args.onSelectTask?.(id, opts);
        if (opts.toggle) {
          setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
          setSelectedId(null);
        } else {
          setPicked([]);
          setSelectedId(id);
        }
      }}
      onOpenTask={(id) => {
        args.onOpenTask?.(id);
        setSelectedId(id);
      }}
      onPickChange={(ids) => {
        args.onPickChange?.(ids);
        setPicked(ids);
        if (ids.length) setSelectedId(null);
      }}
      onClearPicks={() => {
        args.onClearPicks?.();
        setPicked([]);
      }}
      onBoxStart={() => {
        args.onBoxStart?.();
        setSelectedId(null);
      }}
      actionBar={picked.length ? <PickedBar count={picked.length} onClear={() => setPicked([])} /> : undefined}
    />
  );
}

const meta = {
  title: '작업 화면/Timeline',
  component: Timeline,
  args: {
    rows: launchRows,
    today: TODAY,
    now: NOW,
    dependencies: launchDeps,
    getMovePreview: rippleFor(launchRows, launchDeps),
    onScaleChange: fn(),
    onMove: fn(),
    onSelectTask: fn(),
    onOpenTask: fn(),
    onTaskMenu: fn(),
    onPickChange: fn(),
    onClearPicks: fn(),
    onBoxStart: fn(),
  },
  argTypes: {
    defaultScale: { control: 'select', options: TimelineScale.stops },
    scale: { control: false },
    getMovePreview: { control: false },
    actionBar: { control: false },
  },
  parameters: {
    layout: 'padded',
    docs: {
      description: {
        component:
          '프로젝트 타임라인(간트 보기)입니다. 날짜가 있는 작업마다 한 줄을 그리고, 막대를 끌어 옮기거나 양 끝을 끌어 기간을 바꿉니다. 의존 관계는 화살표로, 끄는 동안 밀리는 작업과 고정 일정 충돌은 막대와 따라다니는 안내로 미리 보여 줍니다. 확대하면 하루가 300px을 넘는 순간부터 시간 단위로 바뀌고 시간이 있는 작업은 그 시각에 놓입니다. ' +
          '무엇이 밀리는지(`getMovePreview`)와 놓았을 때 무엇을 바꾸는지(`onMove`)는 앱이 정합니다. 확대 정도를 기억하려면 `scale`과 `onScaleChange`로 직접 들고 있으세요. ' +
          '하루 단위 목록이나 날짜가 없는 작업이 대부분인 화면에는 쓰지 마세요. 그때는 TaskRow 목록이 맞습니다.',
      },
    },
  },
} satisfies Meta<typeof Timeline>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  name: '제품 런칭',
};

export const Interactive: Story = {
  name: '끌어서 옮기기',
  parameters: {
    docs: {
      description: {
        story:
          '상태를 가진 예시입니다. 막대를 끌어 놓으면 날짜가 바뀌고 뒤따르는 작업이 밀립니다. `Shift`나 `⌘` 클릭으로 여러 개를 고르고, 빈 칸에서 `Shift` 드래그로 범위를 고를 수 있어요. 고른 막대 하나를 끌면 함께 움직입니다.',
      },
    },
  },
  render: (args) => <InteractiveTimeline {...args} />,
};

export const Empty: Story = {
  name: '빈 상태',
  args: { rows: [], dependencies: [] },
};

export const OnlyUndated: Story = {
  name: '날짜 없는 작업만',
  args: {
    rows: [
      { id: 'a', title: '보도자료 작성', startDate: null, dueDate: null, color: 'pink' },
      { id: 'b', title: '출시 후 회고', startDate: null, dueDate: null, color: 'blue' },
      { id: 'c', title: '팀 회식 장소 정하기', startDate: null, dueDate: null },
    ],
    dependencies: [],
    emptyHint: '이 프로젝트에는 아직 날짜가 있는 작업이 없어요. 아래 작업을 열어 시작일이나 마감일을 넣어 보세요.',
  },
};

export const ManyRows: Story = {
  name: '작업이 많을 때',
  args: { rows: many.rows, dependencies: many.deps, getMovePreview: rippleFor(many.rows, many.deps) },
};

/** Zoom is read once at mount; the key remounts the timeline when the control changes. */
const zoomed = (scale: number): Story => ({
  args: { defaultScale: scale },
  render: (args) => <Timeline key={args.defaultScale} {...args} />,
});

export const ZoomWeeks: Story = { ...zoomed(TimelineScale.min), name: '가장 좁게 (하루 24px)' };
export const ZoomDays: Story = { ...zoomed(88), name: '날짜 넓게 (하루 88px)' };
export const ZoomWide: Story = { ...zoomed(220), name: '시간 단위 직전 (하루 220px)' };
export const ZoomHours: Story = {
  ...zoomed(576),
  name: '시간 단위 (하루 576px)',
  parameters: {
    docs: {
      description: {
        story: '하루가 300px을 넘으면 머리글에 시간이 나오고, 시간이 있는 작업(디자인 리뷰 미팅 오후 2:00–3:30)이 그 시각에 놓입니다. 세로선은 지금(오후 2:40)입니다.',
      },
    },
  },
};
export const ZoomMax: Story = { ...zoomed(TimelineScale.max), name: '최대 확대 (하루 2880px)' };

export const Picked: Story = {
  name: '여러 개 고른 상태',
  args: {
    picked: ['api', 'qa', 'landing'],
    actionBar: <PickedBar count={3} />,
  },
  parameters: {
    docs: {
      description: {
        story: '고른 작업은 막대와 이름에 테두리가 생기고, 아래 범례 자리에 앱의 일괄 작업 막대가 들어갑니다(여기서는 비슷한 모양의 대역).',
      },
    },
  },
};

export const OpenAndMenu: Story = {
  name: '열린 작업과 메뉴',
  args: { selectedId: 'api', contextId: 'qa' },
  parameters: {
    docs: {
      description: {
        story: '옆 패널에 열린 작업(API 개발)은 이름 줄이 진해지고 막대에 프로젝트 색 테두리가 생깁니다. 우클릭 메뉴가 열린 작업(QA)은 링으로 표시됩니다.',
      },
    },
  },
};
