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
import { serverFeatures, splitSections, type ServerFeature } from './overview'
import { countItems, SUMMARY_PATHS, type Section, type SectionGroup, type SectionValue, type Tally } from './sections'
import type { Status } from './types'

/** What needs attention, what is in use, what else there is to connect, and what the server itself switches. */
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
  const attention: Array<{ text: string; tab: SectionValue }> = [
    ...(unknown ? [{ text: `외부 앱에 반영됐는지 알 수 없는 계정 변경이 ${unknown}건 있어요.`, tab: 'provisioning' as const }] : []),
    ...(siem?.failing ? [{ text: `감사 로그를 보내지 못하는 곳이 ${siem.failing}개 있어요.`, tab: 'siem-streams' as const }] : []),
  ]

  const { used, others } = splitSections(sections, tallyOf)
  const rest = groups.flatMap((group) => {
    const entries = group.sections.filter((section) => others.includes(section))
    return entries.length ? [{ label: group.label, sections: entries }] : []
  })
  const server = serverFeatures(s, formatDateTime)

  return (
    <div className="flex flex-col gap-8">
      {attention.length ? (
        <div className="flex flex-col gap-2">
          {attention.map((entry) => (
            <Alert key={entry.text} variant="warning">
              <AlertDescription>{entry.text}</AlertDescription>
              {canOpen(entry.tab) ? (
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

      {used.length ? (
        <OverviewGroup title="쓰고 있는 기능">
          {used.map((section) => {
            const tally = tallyOf(section.value)?.data
            return (
              <Row key={section.value} title={section.label} protocol={section.protocol} description={section.description} tab={section.value}>
                {tally ? <TallyState tally={tally} /> : <span className="text-xs text-danger-text">불러오지 못함</span>}
              </Row>
            )
          })}
        </OverviewGroup>
      ) : null}

      {rest.length ? <Catalogue title={used.length ? '다른 기능' : '연결할 수 있는 기능'} groups={rest} /> : null}

      <OverviewGroup
        title="서버에서 켜는 기능"
        description={`서버 관리자가 켜고 꺼요.${server.some((feature) => feature.state === 'incomplete') ? ' ‘설정 부족’은 필요한 값이 빠졌다는 뜻이에요.' : ''}`}
      >
        {server.map((feature) => (
          <Row
            key={feature.title}
            title={feature.title}
            protocol={feature.protocol}
            description={feature.details.join(' · ')}
            tab={feature.tab && canOpen(feature.tab) ? feature.tab : undefined}
          >
            <SwitchState state={feature.state} />
          </Row>
        ))}
      </OverviewGroup>
    </div>
  )
}

/** What is not set up yet: a name, a line, and the way in. */
function Catalogue({ title, groups }: { title: string; groups: SectionGroup[] }) {
  return (
    <section className="@container flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
      {groups.map((group) => (
        <div key={group.label} className="flex flex-col gap-1">
          <h3 className="text-xs font-medium text-ink-3">{group.label}</h3>
          <ul className="-mx-2.5 grid gap-x-4 @min-[36rem]:grid-cols-2">
            {group.sections.map((section) => (
              <li key={section.value}>
                <CatalogueLink section={section} />
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  )
}

function CatalogueLink({ section }: { section: Section }) {
  return (
    <Link
      to="/admin/integrations"
      search={{ tab: section.value }}
      className="flex h-full min-h-10 flex-col rounded-md px-2.5 py-1.5 outline-none transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:shadow-(--focus-ring)"
    >
      <span className="text-sm font-medium text-ink">
        {section.label} <span className="text-xs font-normal text-ink-3">{section.protocol}</span>
      </span>
      <span className="text-[13px] text-pretty text-ink-2">{section.description}</span>
    </Link>
  )
}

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

const ROW = 'min-h-11 flex-nowrap rounded-none border-x-0 border-t-0 border-b-border last:border-b-0'

/** One feature: what it is, its state, and, for those who may open it, the way in. */
function Row({ title, protocol, description, tab, children }: { title: string; protocol: string; description: string; tab?: SectionValue; children: ReactNode }) {
  const content = (
    <>
      <ItemContent className="min-w-0">
        <ItemTitle>
          {title}
          <span className="text-xs font-normal text-ink-3">{protocol}</span>
        </ItemTitle>
        {description ? <ItemDescription className="tabular-nums">{description}</ItemDescription> : null}
      </ItemContent>
      <ItemActions className="shrink-0">
        {children}
        {/* The same width with and without a way in, so the states line up. */}
        <span className="flex size-4 items-center justify-center">{tab ? <ChevronRightIcon aria-hidden="true" className="size-4 text-ink-3" /> : null}</span>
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
  return <Badge variant="outline">{tally.total}개 꺼짐</Badge>
}

function SwitchState({ state }: { state: ServerFeature['state'] }) {
  if (state === 'off') return <span className="text-xs text-ink-3">꺼짐</span>
  return state === 'on' ? <Badge variant="success">켜짐</Badge> : <Badge variant="warning">설정 부족</Badge>
}
