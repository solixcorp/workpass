import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChevronRightIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { eventLabel } from '@/lib/audit-labels'
import { formatDateTime } from '@/lib/format'
import { canViewAdminNavPath } from '@/lib/admin-roles'
import { sessionQuery } from '@/lib/queries'

type Overview = {
  counts: { users: number; activeUsers: number; groups: number; apps: number; enabledApps: number }
  services: Array<{ name: string; state: 'ok' | 'off'; note: string }>
  tasks: Array<{ id: string; title: string; count: number; to: string; severity: 'high' | 'normal' }>
  changes: Array<{ id: string; at: string; type: string; outcome: string; actor: string | null }>
  security: {
    windowDays: number
    protectedUsers: number
    activeUsers: number
    threats: { failedSignIns: number; riskStepUps: number; riskDenied: number; locationViolations: number; lockdowns: number }
    openReports: number
  }
}

function Card({ title, to, children }: { title: string; to?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-4 rounded-lg border p-5">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
        {to ? (
          <Link to={to} className="flex items-center gap-0.5 text-[13px] text-ink-2 transition-colors hover:text-ink">
            자세히
            <ChevronRightIcon className="size-3.5" />
          </Link>
        ) : null}
      </div>
      {children}
    </section>
  )
}

/** A count; it leads to its page when the signed-in role can open that. */
function Tile({ label, value, sub, to }: { label: string; value: number; sub?: string; to?: string }) {
  const body = (
    <>
      <span className="text-[13px] text-ink-2">{label}</span>
      <span className="text-2xl font-semibold tracking-[-0.01em] text-ink tabular-nums">{value.toLocaleString('ko-KR')}</span>
      {sub ? <span className="text-xs text-ink-3 tabular-nums">{sub}</span> : null}
    </>
  )
  return to ? (
    <Link to={to} className="flex flex-col gap-1 rounded-lg border p-5 transition-colors hover:border-border-strong hover:bg-tint">
      {body}
    </Link>
  ) : (
    <div className="flex flex-col gap-1 rounded-lg border p-5">{body}</div>
  )
}

/** A progress ring: how much of the active organization has a second factor or a passkey. */
function Ring({ percent }: { percent: number }) {
  const radius = 42
  const circumference = 2 * Math.PI * radius
  return (
    <div className="relative size-24 shrink-0">
      <svg viewBox="0 0 100 100" className="size-full -rotate-90" role="img" aria-label={`보호된 사용자 ${percent}%`}>
        <circle cx="50" cy="50" r={radius} fill="none" strokeWidth="8" stroke="var(--surface-3)" />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          strokeWidth="8"
          strokeLinecap="round"
          stroke="var(--text)"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - percent / 100)}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-lg font-semibold tracking-[-0.01em] text-ink tabular-nums">{percent}%</span>
      </div>
    </div>
  )
}

const THREATS: Array<{ key: keyof Overview['security']['threats']; label: string }> = [
  { key: 'failedSignIns', label: '실패한 로그인' },
  { key: 'riskStepUps', label: '기기 위험으로 추가 인증을 요구한 로그인' },
  { key: 'riskDenied', label: '기기 위험으로 거절한 로그인' },
  { key: 'locationViolations', label: '위치가 바뀌어 끊긴 세션' },
  { key: 'lockdowns', label: '계정 잠금' },
]

export function AdminOverviewPage() {
  const { data: session } = useQuery(sessionQuery)
  /** The address when this role can open it, so nothing here leads to a page that sends it back. */
  const reach = (path: string) => (canViewAdminNavPath(session, path) ? path : undefined)
  const { data, isPending, error } = useQuery({
    queryKey: ['admin', 'overview'],
    queryFn: () => apiFetch<Overview>('/api/admin/overview'),
  })

  if (error) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <PageHeader title="개요" />
        <Alert variant="destructive">
          <AlertDescription>개요를 불러오지 못했어요.</AlertDescription>
        </Alert>
      </div>
    )
  }
  if (isPending) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <PageHeader title="개요" />
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 md:grid-cols-3">
            <Skeleton className="h-28 rounded-lg" />
            <Skeleton className="h-28 rounded-lg" />
            <Skeleton className="h-28 rounded-lg" />
          </div>
          <Skeleton className="h-64 rounded-lg" />
        </div>
      </div>
    )
  }

  const { counts, services, changes, security } = data
  const tasks = data.tasks.filter((task) => reach(task.to))
  const percent = security.activeUsers ? Math.round((security.protectedUsers / security.activeUsers) * 100) : 0
  const totalThreats = Object.values(security.threats).reduce((sum, n) => sum + n, 0)

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader title="개요" />

      <div className="flex flex-col gap-4">
        <div className="grid gap-4 md:grid-cols-3">
          <Tile label="사용자" value={counts.users} sub={`활성 ${counts.activeUsers.toLocaleString('ko-KR')}명`} to={reach('/admin/users')} />
          <Tile label="그룹" value={counts.groups} to={reach('/admin/groups')} />
          <Tile label="앱" value={counts.apps} sub={`켜짐 ${counts.enabledApps}개`} to={reach('/admin/applications')} />
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="상태">
            <ul className="flex flex-col gap-3">
              {services.map((service) => (
                <li key={service.name} className="flex items-center justify-between gap-3 text-sm">
                  <span className="flex items-center gap-2 text-ink">
                    <span className={`size-1.5 shrink-0 rounded-full ${service.state === 'ok' ? 'bg-ok' : 'bg-ink-4'}`} aria-hidden />
                    {service.name}
                  </span>
                  <span className="text-right text-xs text-ink-3">{service.note}</span>
                </li>
              ))}
            </ul>
          </Card>

          <Card title="해야 할 일">
            {tasks.length === 0 ? (
              <p className="py-4 text-center text-sm text-ink-2">지금 처리할 일이 없어요.</p>
            ) : (
              <ul className="-mx-2.5 flex flex-col">
                {tasks.map((task) => (
                  <li key={task.id}>
                    <Link to={task.to} className="flex items-center justify-between gap-3 rounded-md px-2.5 py-2.5 text-sm text-ink transition-colors hover:bg-surface-2">
                      <span>{task.title}</span>
                      <Badge variant={task.severity === 'high' ? 'destructive' : 'secondary'} className="tabular-nums">{task.count}</Badge>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="조직 변경" to={reach('/admin/audit')}>
            {changes.length === 0 ? (
              <p className="py-4 text-center text-sm text-ink-2">최근 변경이 없어요.</p>
            ) : (
              <ul className="flex flex-col divide-y">
                {changes.map((change) => (
                  <li key={change.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                    <span className="flex min-w-0 flex-col">
                      <span className="truncate text-ink">{eventLabel(change.type)}</span>
                      <span className="text-xs text-ink-3">{change.actor ?? '시스템'}</span>
                    </span>
                    <span className="shrink-0 text-xs text-ink-3 tabular-nums">{formatDateTime(change.at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="보안 모니터링" to={reach('/admin/reports')}>
            <div className="flex items-center gap-5">
              <Ring percent={percent} />
              <div className="flex flex-col gap-1">
                <span className="text-sm font-medium text-ink">2차 인증·패스키를 등록한 사용자</span>
                <span className="text-[13px] text-ink-2 tabular-nums">
                  활성 사용자 {security.activeUsers.toLocaleString('ko-KR')}명 중 {security.protectedUsers.toLocaleString('ko-KR')}명
                </span>
              </div>
            </div>
            <div className="flex flex-col gap-3 border-t pt-4">
              <div className="flex items-center justify-between gap-3 text-sm">
                <span className="font-semibold text-ink">최근 {security.windowDays}일 위협 신호</span>
                <Badge variant={totalThreats ? 'warning' : 'outline'} className="tabular-nums">{totalThreats}</Badge>
              </div>
              <ul className="flex flex-col gap-2">
                {THREATS.map((threat) => (
                  <li key={threat.key} className="flex items-center justify-between gap-3 text-[13px] text-ink-2">
                    <span>{threat.label}</span>
                    <span className={`tabular-nums ${security.threats[threat.key] ? 'font-medium text-warn-text' : 'text-ink-3'}`}>{security.threats[threat.key]}</span>
                  </li>
                ))}
                <li className="flex items-center justify-between gap-3 text-[13px] text-ink-2">
                  <span>사용자가 신고한 의심스러운 활동 (처리 전)</span>
                  <span className={`tabular-nums ${security.openReports ? 'font-medium text-danger-text' : 'text-ink-3'}`}>{security.openReports}</span>
                </li>
              </ul>
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
