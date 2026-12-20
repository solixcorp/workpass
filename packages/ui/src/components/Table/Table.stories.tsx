import type { Meta, StoryObj } from '@storybook/react-vite';
import { AvatarStack } from '../Avatar/Avatar';
import { Badge, type BadgeTone } from '../Badge/Badge';
import { Dot } from '../Dot/Dot';
import { Truncate } from '../Text/Text';
import { Table, TableCell, TableHead, TableRow, TableWrap } from './Table';

type Row = { id: string; title: string; project: string; color: string; people: string[]; due: string; status: string; tone?: BadgeTone };

const ROWS: Row[] = [
  { id: '#12', title: '디자인 시안', project: '제품 런칭', color: 'blue', people: ['김하늘'], due: '11월 24일 (화)', status: '2일 지남', tone: 'danger' },
  { id: '#14', title: 'QA 체크리스트', project: '제품 런칭', color: 'blue', people: ['이도윤', '박서연'], due: '11월 27일 (금)', status: '여유 없음', tone: 'warn' },
  { id: '#15', title: '런칭 공지 초안', project: '제품 런칭', color: 'blue', people: ['정유나'], due: '11월 28일 (토)', status: '진행 중', tone: 'info' },
  { id: '#21', title: '인터뷰 질문지', project: '고객 인터뷰', color: 'green', people: ['최민준', '한지호', '김하늘', '이도윤'], due: '12월 2일 (수)', status: '할 일' },
  { id: '#9', title: '가격표 확정', project: '제품 런칭', color: 'blue', people: ['박서연'], due: '11월 20일 (금)', status: '완료', tone: 'ok' },
];

const num = { fontVariantNumeric: 'tabular-nums', color: 'var(--text-3)' } as const;

function Head() {
  return (
    <thead>
      <TableRow>
        <TableHead style={{ width: 56 }}>번호</TableHead>
        <TableHead>작업</TableHead>
        <TableHead>프로젝트</TableHead>
        <TableHead>담당</TableHead>
        <TableHead>마감</TableHead>
        <TableHead>상태</TableHead>
      </TableRow>
    </thead>
  );
}

function Body({ rows }: { rows: Row[] }) {
  return (
    <tbody>
      {rows.map((r) => (
        <TableRow key={r.id}>
          <TableCell style={num}>{r.id}</TableCell>
          <TableCell>{r.title}</TableCell>
          <TableCell>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Dot project={r.color} /> {r.project}
            </span>
          </TableCell>
          <TableCell>
            <span title={r.people.join(', ')} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <AvatarStack size="xs" people={r.people.map((name) => ({ id: name, name }))} />
              <span>{r.people.length > 1 ? `${r.people[0]} 외 ${r.people.length - 1}명` : r.people[0]}</span>
            </span>
          </TableCell>
          <TableCell style={{ whiteSpace: 'nowrap' }}>{r.due}</TableCell>
          <TableCell>
            <Badge tone={r.tone}>{r.status}</Badge>
          </TableCell>
        </TableRow>
      ))}
    </tbody>
  );
}

const meta = {
  title: '컴포넌트/Table',
  component: Table,
  parameters: {
    layout: 'padded',
    docs: {
      description: {
        component:
          '13px 데이터 표. `TableWrap`이 위아래 테두리선을 긋고 표가 넓으면 가로로 스크롤하게 합니다. 기본 `<thead>`/`<tbody>` 안에 `TableRow`, `TableHead`, `TableCell`을 씁니다. 몸통 행은 마우스를 올리면 옅게 칠해집니다. 줄마다 열이 같은 데이터(관리자 화면의 사용자, 시간 기록)에 쓰고, 작업 목록처럼 고르고 끌고 펼치는 목록에는 작업 화면의 TaskRow를 씁니다.',
      },
    },
  },
} satisfies Meta<typeof Table>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  render: (args) => (
    <TableWrap>
      <Table {...args}>
        <Head />
        <Body rows={ROWS} />
      </Table>
    </TableWrap>
  ),
};

export const Empty: Story = {
  name: '빈 표',
  render: () => (
    <TableWrap>
      <Table>
        <Head />
        <tbody>
          <TableRow>
            <TableCell colSpan={6} style={{ textAlign: 'center', padding: '32px 12px', color: 'var(--text-3)' }}>
              이 조건에 맞는 작업이 없어요
            </TableCell>
          </TableRow>
        </tbody>
      </Table>
    </TableWrap>
  ),
};

export const Narrow: Story = {
  name: '좁은 폭 (가로 스크롤)',
  render: () => (
    <div style={{ width: 360 }}>
      <TableWrap>
        <Table>
          <Head />
          <Body rows={ROWS.slice(0, 3)} />
        </Table>
      </TableWrap>
    </div>
  ),
};

export const LongText: Story = {
  name: '긴 글자',
  render: () => (
    <TableWrap>
      <Table style={{ tableLayout: 'fixed', width: 560 }}>
        <thead>
          <TableRow>
            <TableHead style={{ width: '60%' }}>작업</TableHead>
            <TableHead>기록한 시간</TableHead>
            <TableHead>예상</TableHead>
          </TableRow>
        </thead>
        <tbody>
          {[
            { t: '런칭 전에 고객 인터뷰 결과를 반영해서 온보딩 화면의 문구와 순서를 다시 정리하기', a: '3시간 20분', e: '4시간' },
            { t: '디자인 시안', a: '5시간 30분', e: '4시간' },
          ].map((r) => (
            <TableRow key={r.t}>
              <TableCell style={{ maxWidth: 0 }}>
                <Truncate title={r.t} style={{ display: 'block' }}>
                  {r.t}
                </Truncate>
              </TableCell>
              <TableCell style={{ fontVariantNumeric: 'tabular-nums' }}>{r.a}</TableCell>
              <TableCell style={num}>{r.e}</TableCell>
            </TableRow>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  ),
  parameters: {
    docs: { description: { story: '긴 제목은 `Truncate`로 한 줄에서 자르고, 전체 글자는 `title`로 남겨 둡니다.' } },
  },
};
