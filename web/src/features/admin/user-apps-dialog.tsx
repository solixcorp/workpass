import { useQuery } from '@tanstack/react-query'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Flagged } from '@/components/country-flag'
import { countryName } from '@/features/security/sessions'
import { Badge } from '@/components/ui/badge'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  appActivityQuery,
  KIND_LABELS,
  METHOD_LABELS,
  REASON_LABELS,
  RISK_ACTIONS,
  SCOPE_LABELS,
  type Risk,
} from '@/lib/app-activity'
import { formatDateTime, formatDay, formatWhen } from '@/lib/format'
import { PROTOCOL_LABELS } from '@/lib/integrations'

export type ActivityUser = { id: string; name: string; email: string }

function RiskCell({ risk, empty }: { risk: Risk | null; empty?: string }) {
  if (!risk) {
    return <span className="text-xs text-ink-3">{empty ?? '확인 기록 없음'}</span>
  }
  const action = RISK_ACTIONS[risk.action] ?? { label: risk.action, tone: 'outline' as const }
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant={action.tone}>{action.label}</Badge>
        <span className="text-xs text-ink-3">{risk.scope === 'app' ? '이 앱 요청 당시' : '로그인 당시'}</span>
      </div>
      {risk.reasons.length > 0 ? (
        <span className="text-xs text-ink-3">{risk.reasons.map((reason) => REASON_LABELS[reason] ?? reason).join(' · ')}</span>
      ) : null}
    </div>
  )
}

const SCOPES_SHOWN = 3

function Scopes({ scopes }: { scopes: string[] }) {
  if (scopes.length === 0) return <span className="text-xs text-ink-3">—</span>
  const label = (scope: string) => SCOPE_LABELS[scope] ?? scope
  const rest = scopes.slice(SCOPES_SHOWN)
  return (
    <div className="flex max-w-xs flex-wrap gap-1">
      {scopes.slice(0, SCOPES_SHOWN).map((scope) => (
        <Badge key={scope} variant="secondary" className="h-auto max-w-full text-left break-all whitespace-normal" title={scope}>
          {label(scope)}
        </Badge>
      ))}
      {rest.length > 0 ? (
        <Badge variant="outline" title={rest.map(label).join('\n')}>
          +{rest.length}
        </Badge>
      ) : null}
    </div>
  )
}

/** The apps a user is connected to, what they allowed and when, and the device verdict at each moment. */
export function UserAppsDialog({ user, onClose }: { user: ActivityUser | null; onClose: () => void }) {
  return (
    <Dialog open={user !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle>{user?.name} 연결된 앱</DialogTitle>
          <DialogDescription>
            {user?.email}이(가) 로그인하거나 권한을 허용한 앱이에요. 위험도는 그 순간의 기기 판정을 복사해 둔 값이에요. 기기 확인은 이제 항상 실행되므로, 앞으로의 기록에는 채워져요. 이전 기록은 "확인 기록 없음"으로 표시돼요.
          </DialogDescription>
        </DialogHeader>
        {user ? <Body userId={user.id} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function Body({ userId }: { userId: string }) {
  const { data, isPending, error } = useQuery(appActivityQuery(userId))
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>연결된 앱 정보를 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (isPending) return <Skeleton className="h-48 rounded-lg" />
  if (data.apps.length === 0 && data.events.length === 0) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyTitle>연결된 앱이 없어요</EmptyTitle>
          <EmptyDescription>이 사용자가 로그인하거나 권한을 허용한 앱이 아직 없어요.</EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }
  return (
    <Tabs defaultValue="apps" className="gap-4">
      <TabsList>
        <TabsTrigger value="apps">앱 {data.apps.length}</TabsTrigger>
        <TabsTrigger value="events">이력 {data.events.length}</TabsTrigger>
      </TabsList>
      <TabsContent value="apps">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>앱</TableHead>
              <TableHead>허용한 권한</TableHead>
              <TableHead>최근 로그인</TableHead>
              <TableHead>가장 최근 위험도</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.apps.map((app) => (
              <TableRow key={app.subject}>
                <TableCell>
                  <div className="flex flex-col gap-0.5">
                    <span className="font-medium">{app.name}</span>
                    <span className="text-xs text-ink-3 tabular-nums">
                      {PROTOCOL_LABELS[app.protocol] ?? app.protocol} · 로그인 {app.signIns}회
                    </span>
                  </div>
                </TableCell>
                <TableCell>
                  {app.consent ? (
                    <div className="flex flex-col gap-1">
                      <Scopes scopes={app.consent.scopes} />
                      <span className="text-xs text-ink-3 tabular-nums" title={formatDateTime(app.consent.grantedAt)}>{formatDay(app.consent.grantedAt)} 허용</span>
                    </div>
                  ) : (
                    <span className="text-xs text-ink-3">따로 허용하는 단계가 없는 앱</span>
                  )}
                </TableCell>
                <TableCell className="whitespace-nowrap text-ink-2 tabular-nums" title={formatDateTime(app.lastAt)}>{formatWhen(app.lastAt)}</TableCell>
                <TableCell>
                  <RiskCell risk={app.lastRisk} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TabsContent>
      <TabsContent value="events">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>시각</TableHead>
              <TableHead>앱</TableHead>
              <TableHead>구분</TableHead>
              <TableHead>권한</TableHead>
              <TableHead>당시 위험도</TableHead>
              <TableHead>국가</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.events.map((event) => (
              <TableRow key={event.id}>
                <TableCell className="whitespace-nowrap text-ink-2 tabular-nums" title={formatDateTime(event.at)}>{formatWhen(event.at)}</TableCell>
                <TableCell className="font-medium">{event.app.name}</TableCell>
                <TableCell className="whitespace-nowrap">
                  {KIND_LABELS[event.kind]}
                  {event.method ? <span className="text-xs text-ink-3"> · {METHOD_LABELS[event.method] ?? event.method}</span> : null}
                </TableCell>
                <TableCell>
                  <Scopes scopes={event.scopes} />
                </TableCell>
                <TableCell>
                  <RiskCell risk={event.risk} />
                </TableCell>
                <TableCell className="whitespace-nowrap text-ink-2">{event.country ? <Flagged code={event.country}>{countryName(event.country)}</Flagged> : '—'}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TabsContent>
    </Tabs>
  )
}
