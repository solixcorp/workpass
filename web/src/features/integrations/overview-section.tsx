import { useQueries, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import {
  ActivityIcon,
  BadgeCheckIcon,
  FileOutputIcon,
  FolderTreeIcon,
  GlobeLockIcon,
  IdCardIcon,
  KeyRoundIcon,
  LaptopMinimalCheckIcon,
  LogInIcon,
  LogOutIcon,
  RadioTowerIcon,
  ServerIcon,
  SquareTerminalIcon,
  UserRoundCheckIcon,
  WaypointsIcon,
  WorkflowIcon,
  type LucideIcon,
} from 'lucide-react'
import { Alert, AlertAction, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { sectionState, serverFeatures, type SectionState } from './overview'
import { countItems, SUMMARY_PATHS, type Section, type SectionGroup, type SectionValue } from './sections'
import { ServerFeatureList, statusQuery } from './server-features'

const ICONS: Record<SectionValue, LucideIcon> = {
  'identity-providers': LogInIcon,
  'saml-idp': BadgeCheckIcon,
  x509: IdCardIcon,
  'directory-radius': FolderTreeIcon,
  'opp-agents': ServerIcon,
  provisioning: ActivityIcon,
  'auth-servers': KeyRoundIcon,
  'cross-app': WaypointsIcon,
  claims: UserRoundCheckIcon,
  approvals: LogOutIcon,
  'device-posture': LaptopMinimalCheckIcon,
  'access-gateway': GlobeLockIcon,
  pam: SquareTerminalIcon,
  'hooks-workflows': WorkflowIcon,
  'siem-streams': FileOutputIcon,
  signals: RadioTowerIcon,
}

/**
 * Everything there is to connect, always in the same place, each with its state. The cards are there at once;
 * what they say about their state follows when the lists have been read.
 */
export function OverviewSection({ groups }: { groups: readonly SectionGroup[] }) {
  const status = useQuery(statusQuery)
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

  const server = status.data ? serverFeatures(status.data, formatDateTime) : []
  // Those with a page of their own are told there; the rest is all this administrator can see of them.
  const unopened = server.filter((feature) => !feature.tab || !canOpen(feature.tab))
  const unknown = status.data?.scimOutbound.operationCounts.outcome_unknown
  const failing = tallyOf('siem-streams')?.data?.failing
  const attention: Array<{ text: string; tab: SectionValue }> = [
    ...(unknown ? [{ text: `외부 앱에 반영됐는지 알 수 없는 계정 변경이 ${unknown}건 있어요.`, tab: 'provisioning' as const }] : []),
    ...(failing ? [{ text: `감사 로그를 보내지 못하는 곳이 ${failing}개 있어요.`, tab: 'siem-streams' as const }] : []),
  ]

  return (
    <div className="flex flex-col gap-8">
      {status.error ? (
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            서버에서 켜 둔 기능을 확인하지 못했어요.
            <Button variant="outline" size="sm" disabled={status.isFetching} onClick={() => void status.refetch()}>
              다시 불러오기
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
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

      {groups.map((group) => (
        <section key={group.label} className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{group.label}</h2>
          <ul className="grid gap-3 @min-[34rem]:grid-cols-2 @min-[56rem]:grid-cols-3">
            {group.sections.map((section) => (
              <li key={section.value} className="flex">
                <SectionCard section={section} state={sectionState(section.value, tallyOf(section.value), server)} />
              </li>
            ))}
          </ul>
        </section>
      ))}

      {unopened.length ? (
        <section className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">서버에서 켜는 기능</h2>
          <ServerFeatureList features={unopened} />
        </section>
      ) : null}
    </div>
  )
}

/** One thing to connect: the whole card opens it. */
function SectionCard({ section, state }: { section: Section; state: SectionState | null }) {
  const Icon = ICONS[section.value]
  return (
    <Item variant="outline" size="sm" className="flex-nowrap items-start" asChild>
      <Link to="/admin/integrations" search={{ tab: section.value }}>
        <ItemMedia variant="icon">
          <Icon />
        </ItemMedia>
        <ItemContent className="min-w-0 gap-0.5">
          <ItemTitle className="flex-wrap gap-x-1.5 gap-y-0">
            {section.label}
            <span className="text-xs font-normal text-ink-3">{section.protocol}</span>
          </ItemTitle>
          <ItemDescription className="line-clamp-none text-[13px]">{section.description}</ItemDescription>
        </ItemContent>
        {state ? (
          <ItemActions className="shrink-0">
            <Badge variant={state.tone}>{state.text}</Badge>
          </ItemActions>
        ) : null}
      </Link>
    </Item>
  )
}
