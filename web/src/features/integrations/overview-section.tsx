import { useQueries, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChevronRightIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Alert, AlertAction, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { countItems, SUMMARY_PATHS, type Section, type SectionGroup, type SectionValue, type Tally } from './sections'
import type { Status } from './types'

/** Where to look first: what needs attention, what is on, what is not set up yet, and a way into each. */
export function OverviewSection({ groups }: { groups: readonly SectionGroup[] }) {
  const status = useQuery({ queryKey: ['admin', 'integrations', 'status'], queryFn: () => apiFetch<Status>('/api/admin/integrations/status') })
  const sections = groups.flatMap((group) => group.sections)
  const counted = sections.flatMap((section) => {
    const paths = SUMMARY_PATHS[section.value]
    return paths ? [{ value: section.value, paths }] : []
  })
  const tallies = useQueries({
    queries: counted.map(({ value, paths }) => ({
      queryKey: ['admin', 'integrations', 'summary', value],
      queryFn: async () => countItems(await Promise.all(paths.map((path) => apiFetch(`/api/admin/${path}`)))),
    })),
  })
  const tallyOf = (value: SectionValue) => tallies[counted.findIndex((entry) => entry.value === value)]
  const canOpen = (value: SectionValue) => sections.some((section) => section.value === value)

  if (status.isPending || tallies.some((tally) => tally.isPending)) {
    return (
      <div className="flex flex-col gap-3">
        <Skeleton className="h-6 w-32 rounded-md" />
        <Skeleton className="h-52 rounded-lg" />
        <Skeleton className="h-52 rounded-lg" />
      </div>
    )
  }
  if (status.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
          연동 현황을 불러오지 못했어요.
          <Button variant="outline" size="sm" disabled={status.isFetching} onClick={() => void status.refetch()}>
            다시 불러오기
          </Button>
        </AlertDescription>
      </Alert>
    )
  }

  const s = status.data
  const unknown = s.scimOutbound.operationCounts.outcome_unknown
  const siem = tallyOf('siem-streams')?.data
  const attention: Array<{ text: string; tab?: SectionValue }> = [
    ...(unknown ? [{ text: `외부 앱에 반영됐는지 알 수 없는 계정 변경이 ${unknown}건 있어요.`, tab: 'provisioning' as const }] : []),
    ...(siem?.failing ? [{ text: `감사 로그를 보내지 못하는 곳이 ${siem.failing}개 있어요.`, tab: 'siem-streams' as const }] : []),
  ]

  const own = sections.filter((section) => !SERVER_SECTIONS.includes(section.value))
  const used = own.filter((section) => tallyOf(section.value)?.data?.on)
  const others = own.filter((section) => !used.includes(section))
  const row = (section: Section) => {
    const query = tallyOf(section.value)
    return (
      <Row key={section.value} title={section.label} protocol={section.protocol} description={section.description} tab={section.value}>
        {!query ? (
          // The server writes an audit entry each time the server list is read, so it is not read just to count.
          <span className="text-xs text-ink-3">열어서 확인</span>
        ) : query.data ? (
          <TallyState tally={query.data} />
        ) : (
          <span className="text-xs text-danger-text">불러오지 못함</span>
        )}
      </Row>
    )
  }

  return (
    <div className="flex flex-col gap-8">
      {attention.length ? (
        <div className="flex flex-col gap-2">
          {attention.map((entry) => (
            <Alert key={entry.text} variant="warning">
              <AlertDescription>{entry.text}</AlertDescription>
              {entry.tab && canOpen(entry.tab) ? (
                <AlertAction>
                  <Button asChild variant="outline" size="sm">
                    <Link to="/admin/integrations" search={{ tab: entry.tab }}>
                      확인하기
                    </Link>
                  </Button>
                </AlertAction>
              ) : null}
            </Alert>
          ))}
        </div>
      ) : null}

      {used.length ? <OverviewGroup title="쓰고 있는 기능">{used.map(row)}</OverviewGroup> : null}
      {others.length ? <OverviewGroup title={used.length ? '그 밖의 기능' : '쓸 수 있는 기능'}>{others.map(row)}</OverviewGroup> : null}

      <OverviewGroup title="서버 설정으로 켜는 기능" description="배포할 때 환경변수로 켜고 꺼요. ‘설정 부족’은 필요한 값이 빠졌다는 뜻이에요.">
        <Row
          title="계정 보내기"
          protocol="SCIM"
          tab={canOpen('provisioning') ? 'provisioning' : undefined}
          description={[
            s.scimOutbound.baseUrlHost,
            s.scimApplicationTargets.configured ? `앱 ${s.scimApplicationTargets.configured}개 연결, ${s.scimApplicationTargets.enabled}개 켜짐` : null,
            `성공 ${s.scimOutbound.operationCounts.succeeded}, 실패 ${s.scimOutbound.operationCounts.failed}, 대기 ${s.scimOutbound.operationCounts.pending + s.scimOutbound.operationCounts.in_progress}`,
            lastActivity(s.scimOutbound.lastActivityAt),
          ]}
        >
          <SwitchState {...s.scimOutbound} />
        </Row>
        <Row title="계정 받기" protocol="SCIM" description={['외부 인사 시스템이 이곳의 사용자를 만들고 고쳐요.', lastActivity(s.scimInbound.lastActivityAt)]}>
          <SwitchState {...s.scimInbound} />
        </Row>
        <Row
          title="보안 이벤트 보내기"
          protocol="SSF"
          tab={canOpen('signals') ? 'signals' : undefined}
          description={[`받는 시스템 ${s.ssfSender.streamCount}개`, lastActivity(s.ssfSender.lastActivityAt)]}
        >
          <SwitchState {...s.ssfSender} />
        </Row>
        <Row
          title="보안 이벤트 받기"
          protocol="SSF"
          tab={canOpen('signals') ? 'signals' : undefined}
          description={[`보내는 시스템 ${s.ssfReceiver.streamCount}개`, lastActivity(s.ssfReceiver.lastActivityAt)]}
        >
          <SwitchState {...s.ssfReceiver} />
        </Row>
        <Row
          title="앱에 보내는 정보"
          protocol="클레임"
          tab={canOpen('claims') ? 'claims' : undefined}
          description={[
            `소속 조직 ${onOff(s.claims.accountClaimsEnabled)}`,
            `속성 ${onOff(s.claims.attributeClaimsEnabled)}`,
            `SCIM으로 속성 전달 ${onOff(s.claims.scimAttributeReleaseEnabled)}`,
          ]}
        >
          <SwitchState enabled={s.claims.accountClaimsEnabled || s.claims.attributeClaimsEnabled} configured />
        </Row>
      </OverviewGroup>
    </div>
  )
}

/** Their state comes from the server's settings, so they are listed with those. */
const SERVER_SECTIONS: readonly SectionValue[] = ['provisioning', 'signals', 'claims']

const onOff = (on: boolean) => (on ? '켜짐' : '꺼짐')
const lastActivity = (value: string | null) => (value ? `마지막 활동 ${formatDateTime(value)}` : null)

function OverviewGroup({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
        {description ? <p className="text-[13px] text-ink-2">{description}</p> : null}
      </div>
      <div className="flex flex-col overflow-hidden rounded-lg border">{children}</div>
    </section>
  )
}

const ROW = 'flex-nowrap rounded-none border-x-0 border-t-0 border-b-border last:border-b-0'

/** One feature: what it is, its state, and, for those who may open it, the way in. */
function Row({
  title,
  protocol,
  description,
  tab,
  children,
}: {
  title: string
  protocol: string
  description: string | Array<string | null>
  tab?: SectionValue
  children: ReactNode
}) {
  const content = (
    <>
      <ItemContent className="min-w-0">
        <ItemTitle>
          {title}
          <span className="text-xs font-normal text-ink-3">{protocol}</span>
        </ItemTitle>
        <ItemDescription className="tabular-nums">{Array.isArray(description) ? description.filter(Boolean).join(' · ') : description}</ItemDescription>
      </ItemContent>
      <ItemActions className="shrink-0">
        {children}
        {tab ? <ChevronRightIcon aria-hidden="true" className="size-4 text-ink-3" /> : null}
      </ItemActions>
    </>
  )
  if (!tab) return <Item className={ROW}>{content}</Item>
  return (
    <Item asChild className={ROW}>
      <Link to="/admin/integrations" search={{ tab }}>
        {content}
      </Link>
    </Item>
  )
}

function TallyState({ tally }: { tally: Tally }) {
  if (tally.on) return <Badge variant="success">{tally.on}개 사용 중</Badge>
  if (tally.total) return <Badge variant="outline">{tally.total}개 꺼짐</Badge>
  return <span className="text-xs text-ink-3">설정 안 함</span>
}

function SwitchState({ enabled, configured }: { enabled: boolean; configured: boolean }) {
  if (!enabled) return <span className="text-xs text-ink-3">꺼짐</span>
  return configured ? <Badge variant="success">켜짐</Badge> : <Badge variant="warning">설정 부족</Badge>
}
