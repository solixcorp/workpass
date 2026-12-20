import type { Meta, StoryObj } from '@storybook/react-vite';
import { fn } from 'storybook/test';
import { Button } from '../../components/Button/Button';
import { Segment, SegmentedControl } from '../../components/Segmented/Segmented';
import { Icon } from '../../icons/Icon';
import { EmptyState, Page, PageHeader, TaskGroup } from './Page';

/** A stand-in for the app's task row, so the frame can be seen without it. */
function Row({ title, meta, done = false }: { title: string; meta?: string; done?: boolean }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        minHeight: 40,
        padding: '0 8px',
        borderBottom: '1px solid var(--border)',
        fontSize: 'var(--fs-base)',
        color: done ? 'var(--text-3)' : 'var(--text)',
      }}
    >
      <Icon name={done ? 'checkCircle' : 'circle'} size={18} style={{ color: 'var(--text-3)', flexShrink: 0 }} />
      <span style={{ flex: 1, minWidth: 0, textDecoration: done ? 'line-through' : undefined }}>{title}</span>
      {meta && <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{meta}</span>}
    </div>
  );
}

const meta = {
  title: '작업 화면/Page',
  component: Page,
  parameters: {
    layout: 'fullscreen',
    docs: {
      description: {
        component:
          '목록 화면의 틀입니다. `Page`는 가운데 760px 읽기 열(보드와 대시보드는 `wide`로 1200px), `PageHeader`는 28px 제목과 한 줄 설명, 오른쪽 동작 버튼, `TaskGroup`은 제목과 개수가 붙은 작업 묶음(접을 수 있음), `EmptyState`는 비어 있을 때의 안내입니다. 설정 화면처럼 작업 목록이 아닌 곳에서는 `TaskGroup` 대신 `Heading`을 쓰세요.',
      },
    },
  },
} satisfies Meta<typeof Page>;

export default meta;
type Story = StoryObj<typeof meta>;

export const TodayPage: Story = {
  name: '오늘 화면',
  render: () => (
    <Page>
      <PageHeader
        title="오늘"
        description="11월 25일 수요일 · 작업 5개 · 1개 지남"
        actions={
          <>
            <Button variant="outline" size="sm" onClick={fn()}>
              <Icon name="clock" size={14} /> 시간표
            </Button>
            <Button size="sm" onClick={fn()}>
              <Icon name="plus" size={14} /> 새 작업 <kbd>N</kbd>
            </Button>
          </>
        }
      />
      <TaskGroup title="지난 작업" tone="danger" count={1}>
        <Row title="디자인 시안 피드백 정리" meta="어제" />
      </TaskGroup>
      <TaskGroup title="오늘" tone="accent" count={3}>
        <Row title="제품 런칭 발표 자료 마무리" meta="제품 런칭" />
        <Row title="베타 사용자 인터뷰 일정 잡기" meta="리서치" />
        <Row title="결제 화면 문구 검토" meta="제품 런칭" />
      </TaskGroup>
      <TaskGroup title="완료" tone="muted" count={1} collapsible defaultCollapsed onCollapsedChange={fn()}>
        <Row title="주간 회의록 공유" done />
      </TaskGroup>
    </Page>
  ),
};

export const Header: Story = {
  name: 'PageHeader',
  render: () => (
    <Page>
      <PageHeader title="제품 런칭" description="12월 3일 출시 · 작업 24개 중 17개 완료" actions={<Button variant="outline" size="sm">공유</Button>} />
      <PageHeader title="설정" description="계정, 알림, 연결된 서비스를 관리해요." />
      <PageHeader
        title="2026년 하반기 고객 경험 개선 프로젝트 · 온보딩 흐름 전면 재설계와 결제 화면 정리"
        description="제목이 길면 한 줄에서 말줄임표로 잘려요."
        actions={<Button size="sm">새 작업</Button>}
      />
      <PageHeader title="예정" description="앞으로 2주 동안의 작업">
        <div style={{ marginTop: 16 }}>
          <SegmentedControl size="sm" role="group" aria-label="보기">
            <Segment active aria-pressed="true">
              목록
            </Segment>
            <Segment aria-pressed="false">타임라인</Segment>
          </SegmentedControl>
        </div>
      </PageHeader>
    </Page>
  ),
};

export const Groups: Story = {
  name: 'TaskGroup 톤',
  render: () => (
    <Page>
      <TaskGroup title="지난 작업" tone="danger" count={2}>
        <Row title="견적서 회신" meta="11월 21일" />
        <Row title="디자인 시안 피드백 정리" meta="어제" />
      </TaskGroup>
      <TaskGroup title="오늘" tone="accent" count={1} hint="진행 중인 작업 포함">
        <Row title="제품 런칭 발표 자료 마무리" />
      </TaskGroup>
      <TaskGroup title="이번 주" count={2} aside={<Button variant="ghost" size="xs">모두 보기</Button>}>
        <Row title="베타 사용자 인터뷰" meta="11월 27일" />
        <Row title="출시 공지 초안" meta="11월 28일" />
      </TaskGroup>
      <TaskGroup title="완료" tone="muted" count={1}>
        <Row title="주간 회의록 공유" done />
      </TaskGroup>
    </Page>
  ),
};

export const Collapsible: Story = {
  name: '접을 수 있는 그룹',
  render: () => (
    <Page>
      <TaskGroup title="프로젝트 없음" count={3} collapsible onCollapsedChange={fn()}>
        <Row title="치과 예약" />
        <Row title="세금 계산서 발행" />
        <Row title="노트북 반납" />
      </TaskGroup>
      <TaskGroup title="완료" tone="muted" count={12} collapsible defaultCollapsed onCollapsedChange={fn()}>
        <Row title="주간 회의록 공유" done />
      </TaskGroup>
    </Page>
  ),
};

export const EmptyGroup: Story = {
  name: '빈 그룹',
  render: () => (
    <Page>
      <TaskGroup title="오늘" tone="accent" count={0} empty="오늘 할 일이 없어요. 예정에서 하나 가져와 보세요." />
    </Page>
  ),
};

export const Empty: Story = {
  name: 'EmptyState',
  render: () => (
    <Page>
      <EmptyState
        icon="inbox"
        title="인박스가 비었어요"
        body="날짜나 프로젝트 없이 적은 작업이 여기 모여요. 생각나는 대로 적어 두고 나중에 정리하세요."
        action={
          <Button size="sm" onClick={fn()}>
            <Icon name="plus" size={14} /> 새 작업
          </Button>
        }
      />
      <EmptyState icon="search" title="찾는 작업이 없어요" body="다른 검색어나 작업 번호(#12)로 찾아보세요." />
      <EmptyState title="아직 완료한 작업이 없어요" />
    </Page>
  ),
};

export const Wide: Story = {
  name: '넓은 페이지 (wide)',
  render: () => (
    <Page wide>
      <PageHeader title="파급 예측" description="일정이 밀리면 어떤 마감이 위험해지는지 봐요." />
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))',
          gap: 16,
        }}
      >
        {['제품 런칭', '리서치', '운영'].map((p) => (
          <div key={p} style={{ padding: 'var(--inset-lg)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)' }}>
            <div style={{ fontWeight: 600 }}>{p}</div>
            <div style={{ marginTop: 4, fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>마감 위험 없음</div>
          </div>
        ))}
      </div>
    </Page>
  ),
};
