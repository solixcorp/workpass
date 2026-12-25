import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChevronRightIcon, CircleCheckIcon } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { canCallAdminApi, canViewAdminNavPath, isSuperAdmin } from '@/lib/admin-roles'
import { DEVICE_CHECK_USAGE, deviceCheckUsageQuery } from '@/lib/device-checks'
import { eventLabel } from '@/lib/audit-labels'
import { formatDateTime, formatWhen } from '@/lib/format'
import { sessionQuery } from '@/lib/queries'
import { RESOURCE_KIND_LABELS, resourceText, type AuditResource } from '@/features/audit/types'
import { THREAT_SEARCH, type Threat } from './list-logic'
import { DeviceCheckMeter } from './device-check-usage'

type Overview = {
  counts: { users: number; activeUsers: number; groups: number; apps: number; enabledApps: number }
  services: Array<{ name: string; state: 'ok' | 'off'; note: string }>
  tasks: Array<{ id: string; title: string; count: number; to: string; search?: Record<string, string>; severity: 'high' | 'normal' }>
  changes: Array<{ id: string; at: string; type: string; outcome: string; actor: string | null; resource?: AuditResource | null }>
  security: {
    windowDays: number
    protectedUsers: number
    activeUsers: number
    threats: Record<Threat, number>
    openReports: number
  }
}

const THREATS: Array<{ key: Threat; label: string }> = [
  { key: 'failedSignIns', label: '실패한 로그인' },
  { key: 'riskStepUps', label: '기기 위험으로 추가 인증을 요구한 로그인' },
  { key: 'riskDenied', label: '기기 위험으로 거절한 로그인' },
  { key: 'locationViolations', label: '위치가 바뀌어 끊긴 세션' },
  { key: 'lockdowns', label: '계정 잠금' },
]

/** Recent changes shown; the rest are in the log. */
const CHANGES = 5

const number = (value: number) => value.toLocaleString('ko-KR')

function Card({ title, more, children, className }: { title: string; more?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`flex flex-col gap-3 rounded-lg border p-5 ${className ?? ''}`}>
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
        {more}
      </div>
      {children}
    </section>
  )
}

const MORE = 'flex items-center gap-0.5 text-[13px] text-ink-2 transition-colors hover:text-ink max-md:-my-2.5 max-md:min-h-10'

/** One line that leads somewhere, or a plain line when this role cannot go there. */
function Line({ children, link }: { children: ReactNode; link?: Pick<ComponentProps<typeof Link>, 'to' | 'search'> }) {
  return (
    <li>
      {link ? (
        <Link {...link} className="flex items-center gap-3 rounded-md px-2.5 py-2.5 text-sm text-ink transition-colors hover:bg-surface-2">
          {children}
          <ChevronRightIcon className="size-4 shrink-0 text-ink-3" />
        </Link>
      ) : (
        <div className="flex items-center gap-3 px-2.5 py-2.5 pr-9.5 text-sm text-ink">{children}</div>
      )}
    </li>
  )
}

/** A count; it leads to its page when the signed-in role can open that. */
function Tile({ label, value, sub, to }: { label: string; value: number; sub?: string; to?: string }) {
  const body = (
    <>
      <span className="text-[13px] text-ink-2">{label}</span>
      <span className="text-xl font-semibold tracking-[-0.01em] text-ink tabular-nums">{number(value)}</span>
      {sub ? <span className="text-xs text-ink-3 tabular-nums">{sub}</span> : null}
    </>
  )
  const look = 'flex min-w-0 flex-col gap-0.5 rounded-lg border px-4 py-3'
  return to ? (
    <Link to={to} className={`${look} transition-colors hover:border-border-strong hover:bg-tint`}>
      {body}
    </Link>
  ) : (
    <div className={look}>{body}</div>
  )
}

export function AdminOverviewPage() {
  const { data: session } = useQuery(sessionQuery)
  /** The address when this role can open it, so nothing here leads to a page that sends it back. */
  const reach = (path: string) => (canViewAdminNavPath(session, path) ? path : undefined)
  const { data, isPending, error } = useQuery({
    queryKey: ['admin', 'overview'],
    queryFn: () => apiFetch<Overview>('/api/admin/overview'),
  })
  // This month's device checks, for the roles that may read the count; nothing without a Fingerprint key.
  const usage = useQuery({ ...deviceCheckUsageQuery, enabled: canCallAdminApi(session, 'GET', DEVICE_CHECK_USAGE) })
  // What waits on this person, which the organization's own to-dos do not say.
  const reviews = useQuery({
    queryKey: ['access', 'reviews'],
    queryFn: async () => (await apiFetch<{ pending: unknown[] }>('/api/access-requests/reviews')).pending,
  })

  if (error || isPending) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <PageHeader title="개요" />
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>개요를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : (
          <div className="flex flex-col gap-4">
            <Skeleton className="h-36 rounded-lg" />
            <Skeleton className="h-20 rounded-lg" />
            <Skeleton className="h-64 rounded-lg" />
          </div>
        )}
      </div>
    )
  }

  const { counts, services, security } = data
  const changes = data.changes.slice(0, CHANGES)
  const mine = reviews.data?.length ?? 0
  const todo = [
    ...(mine ? [{ id: 'reviews', title: '내가 승인하거나 거절할 접근 요청', count: mine, to: '/requests', severity: 'normal' as const }] : []),
    ...data.tasks.filter((task) => task.count > 0 && reach(task.to)),
  ]
  const threats = THREATS.filter((threat) => security.threats[threat.key] > 0)
  const percent = security.activeUsers ? Math.round((security.protectedUsers / security.activeUsers) * 100) : 0
  const audit = reach('/admin/audit')
  const reports = reach('/admin/reports')
  const delivery = reach('/admin/delivery')

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader title="개요" />

      <div className="flex flex-col gap-4">
        <Card title="해야 할 일">
          {todo.length === 0 ? (
            <p className="flex items-center gap-2 py-1 text-sm text-ink-2">
              <CircleCheckIcon className="size-4 text-ink-3" />
              지금 처리할 일이 없어요.
            </p>
          ) : (
            <ul className="-mx-2.5 flex flex-col">
              {todo.map((task) => (
                <Line
                  key={task.id}
                  // Only the full administrator gets a list of accounts, so only they are led to these people.
                  link={task.id === 'passwords' && !isSuperAdmin(session) ? undefined : { to: task.to, search: ('search' in task ? task.search : undefined) as never }}
                >
                  <span className="min-w-0 flex-1">{task.title}</span>
                  <Badge variant={task.severity === 'high' ? 'destructive' : 'secondary'} className="tabular-nums">{number(task.count)}</Badge>
                </Line>
              ))}
            </ul>
          )}
        </Card>

        <div className="grid grid-cols-3 gap-2 sm:gap-4">
          <Tile label="사용자" value={counts.users} sub={`활성 ${number(counts.activeUsers)}명`} to={reach('/admin/users')} />
          <Tile label="그룹" value={counts.groups} to={reach('/admin/groups')} />
          <Tile label="앱" value={counts.apps} sub={`켜짐 ${number(counts.enabledApps)}개`} to={reach('/admin/applications')} />
        </div>

        <div className="grid items-start gap-4 lg:grid-cols-2">
          <Card
            title="보안"
            more={
              reports ? (
                <Link to={reports} className={MORE}>
                  신고 내역
                  <ChevronRightIcon className="size-3.5" />
                </Link>
              ) : null
            }
          >
            <p className="text-sm text-ink-2 tabular-nums">
              {/* Changing the rule is the full administrator's, on the settings page. */}
              {isSuperAdmin(session) ? (
                <Link to="/admin/settings" search={{ section: 'mfa' }} className="underline-offset-4 hover:text-ink hover:underline max-md:-my-3 max-md:inline-block max-md:py-3">
                  2차 인증·패스키 등록 {percent}%
                </Link>
              ) : (
                `2차 인증·패스키 등록 ${percent}%`
              )}
              {' '}
              <span className="text-ink-3">
                (활성 {number(security.activeUsers)}명 중 {number(security.protectedUsers)}명)
              </span>
            </p>
            <div className="flex flex-col gap-1 border-t pt-3">
              <h3 className="text-[13px] font-medium text-ink">최근 {security.windowDays}일 위협 신호</h3>
              {threats.length === 0 && security.openReports === 0 ? (
                <p className="text-[13px] text-ink-2">눈에 띄는 신호가 없어요.</p>
              ) : (
                <ul className="-mx-2.5 flex flex-col">
                  {security.openReports ? (
                    <Line link={reports ? { to: reports } : undefined}>
                      <span className="min-w-0 flex-1">처리하지 않은 의심 활동 신고</span>
                      <span className="font-medium text-danger-text tabular-nums">{number(security.openReports)}</span>
                    </Line>
                  ) : null}
                  {threats.map((threat) => (
                    <Line key={threat.key} link={audit ? { to: audit, search: THREAT_SEARCH[threat.key] as never } : undefined}>
                      <span className="min-w-0 flex-1">{threat.label}</span>
                      <span className="font-medium text-warn-text tabular-nums">{number(security.threats[threat.key])}</span>
                    </Line>
                  ))}
                </ul>
              )}
            </div>
          </Card>

          <div className="flex flex-col gap-4">
            <Card title="상태">
              <ul className="flex flex-col gap-3">
                {services.map((service) => (
                  <li key={service.name} className="flex items-center justify-between gap-3 text-sm">
                    <span className="flex items-center gap-2 text-ink">
                      <span className={`size-1.5 shrink-0 rounded-full ${service.state === 'ok' ? 'bg-ok' : 'bg-ink-4'}`} aria-hidden />
                      {service.name}
                    </span>
                    {/* Mail and text messages are set up on the delivery page. */}
                    {service.state === 'off' && delivery && /메일|SMS/.test(service.name) ? (
                      <Link to={delivery} className="text-right text-xs text-ink-2 underline underline-offset-4 hover:text-ink max-md:-my-3 max-md:py-3">
                        {service.note}
                      </Link>
                    ) : (
                      <span className="text-right text-xs text-ink-3">{service.note}</span>
                    )}
                  </li>
                ))}
              </ul>
            </Card>
            {usage.data?.configured ? (
              <Card
                title="기기 확인"
                more={
                  isSuperAdmin(session) ? (
                    <Link to="/admin/settings" search={{ section: 'advanced' }} className={MORE}>
                      설정
                      <ChevronRightIcon className="size-3.5" />
                    </Link>
                  ) : null
                }
              >
                <DeviceCheckMeter usage={usage.data} />
              </Card>
            ) : null}
          </div>

          <Card
            title="최근 변경"
            className="lg:col-span-2"
            more={
              audit ? (
                <Link to={audit} className={MORE}>
                  감사 로그
                  <ChevronRightIcon className="size-3.5" />
                </Link>
              ) : null
            }
          >
            {changes.length === 0 ? (
              <p className="text-sm text-ink-2">최근 변경이 없어요.</p>
            ) : (
              <ul className="flex flex-col divide-y">
                {changes.map((change) => (
                  <li key={change.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                    <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                      <span className="text-ink">{eventLabel(change.type)}</span>
                      {change.resource ? (
                        <span className="min-w-0 break-all text-ink" title={`${RESOURCE_KIND_LABELS[change.resource.kind]} ${change.resource.id ?? ''}`.trim()}>
                          {resourceText(change.resource)}
                        </span>
                      ) : null}
                      <span className="text-xs text-ink-3">{change.actor ?? '시스템'}</span>
                      {change.outcome === 'failure' ? <Badge variant="destructive">실패</Badge> : null}
                    </span>
                    <span className="shrink-0 text-xs text-ink-3 tabular-nums" title={formatDateTime(change.at)}>
                      {formatWhen(change.at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </div>
  )
}
