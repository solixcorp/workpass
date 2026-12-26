import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { toast } from 'sonner'
import { BackLink } from '@/components/back-link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { runBulk } from '@/components/selection-bar'
import { Flagged } from '@/components/country-flag'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ReportDialog } from '@/features/me/report-dialog'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { DevicesError } from './devices-error'
import { Facts, networkText, RiskValue } from './facts'
import { devicesQuery, endIfThere, TRUST_NOTE, trustedDevicesQuery, type DeviceSession } from './lists'
import { useReverification } from './reverify'
import { ROW_BUTTON, Rows } from './row'
import { activeAt, APPS_STAY, devicesOf, findDevice, firstFew, fullPlace, shortPlace, trustBlockedReason, unusedDays, type Device, type SessionGroup } from './sessions'

/** How many of a device's sign-ins show before "더 보기". */
const SHOWN = 5

/** One device, by the id of any of its sign-ins: what is known of it, and what can be done about it. */
export function DevicePage({ id }: { id: string | null }) {
  const query = useQuery(devicesQuery)
  const device = query.data ? findDevice(devicesOf(query.data), id) : null
  if (device) return <Known device={device} id={id} />
  return (
    <Page title={query.data ? '없는 기기예요' : '기기'} description={query.data ? '로그아웃한 지 오래됐거나 이미 목록에서 빠진 기기예요.' : undefined}>
      {query.error ? (
        <DevicesError query={query}>기기를 불러오지 못했어요.</DevicesError>
      ) : query.isPending ? (
        <Skeleton className="h-64 rounded-lg" />
      ) : (
        <Button variant="outline" className={cn('w-fit', ROW_BUTTON)} asChild>
          <Link to="/security" search={{ view: 'devices' } as never}>
            내 기기 보기
          </Link>
        </Button>
      )}
    </Page>
  )
}

function Page({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security" search={{ view: 'devices' }}>
          내 기기
        </BackLink>
        <PageHeader className="pt-0" title={title} description={description} />
      </div>
      {children}
    </div>
  )
}

function Known({ device, id }: { device: Device; id: string | null }) {
  const [reporting, setReporting] = useState(false)
  const { group, newest } = device
  const sessions = group?.sessions ?? []
  const signOut = useSignOut(device, id)
  // The newest sign-in that is in the history is the one an administrator can look up.
  const loginId = (group ? sessions.find((session) => session.loginId)?.loginId : newest.loginId) ?? undefined
  const place = device.place || '위치 알 수 없음'
  const advice = adviceOf(device)
  const [all, setAll] = useState(false)
  const few = firstFew(sessions, SHOWN)

  return (
    <Page
      title={device.name}
      description={
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {device.current ? <Badge variant="success">지금 쓰는 기기</Badge> : null}
          {device.trusted ? <Badge variant="outline">신뢰함</Badge> : null}
          {group ? null : <Badge variant="outline">로그아웃됨</Badge>}
          <span>{device.current ? '접속 중' : `${group ? '마지막 활동' : '마지막 로그인'} ${formatDateTime(device.lastAt)}`}</span>
        </span>
      }
    >
      <div className="flex flex-col gap-3 empty:hidden">
        {advice ? <p className={cn('text-[13px] break-keep', device.risk === 'risky' ? 'text-danger-text' : 'text-warn-text')}>{advice}</p> : null}
        <div className="flex flex-wrap gap-2 empty:hidden">
          {group && !device.current ? (
            <Button variant="outline" className={ROW_BUTTON} disabled={signOut.pending} onClick={() => signOut.ask(sessions)}>
              로그아웃
            </Button>
          ) : null}
          {group ? <TrustButton group={group} trusted={device.trusted} /> : null}
          {device.current ? null : (
            <Button variant="outline" className={ROW_BUTTON} onClick={() => setReporting(true)}>
              모르는 기기예요
            </Button>
          )}
        </div>
        {group && !device.trusted && trustBlockedReason(group) ? <p className="text-[13px] text-pretty break-keep text-ink-2">{trustBlockedReason(group)}</p> : null}
      </div>

      <Section title="접속 정보" note={sessions.length > 1 ? '가장 최근에 쓴 로그인 기준이에요.' : undefined}>
        <div className="rounded-lg border px-4 py-4">
          <Facts
            items={[
              { label: 'IP', value: newest.ipAddress },
              { label: '대략적인 위치', value: newest.location ? <Flagged code={newest.location.country}>{fullPlace(newest.location)}</Flagged> : null },
              { label: '통신망', value: networkText(newest.network) },
              { label: '기기 위험도', value: <RiskValue risk={{ level: newest.trust.level, score: newest.trust.score, reasons: newest.riskReasons }} /> },
              { label: '첫 로그인', value: formatDateTime(device.firstSeenAt) },
            ]}
          />
        </div>
      </Section>

      {sessions.length > 1 ? (
        <Section title={`로그인 ${sessions.length}개`}>
          <Rows>
            {(all ? sessions : few).map((session) => (
              <li key={session.id} className="flex items-center gap-3 px-4 py-2">
                <span className="flex min-w-0 flex-1 flex-col">
                  <span className="text-sm text-ink">{formatDateTime(activeAt(session))}</span>
                  <span className="text-[13px] wrap-anywhere text-ink-2">{session.ipAddress ?? 'IP 기록이 없어요'}
                    {shortPlace(session.location) ? (
                      <>
                        {' · '}
                        <Flagged code={session.location?.country}>{shortPlace(session.location)}</Flagged>
                      </>
                    ) : null}</span>
                </span>
                <Button variant="ghost" size="sm" className={ROW_BUTTON} disabled={signOut.pending} aria-label={`${formatDateTime(activeAt(session))} 로그인 종료`} onClick={() => signOut.ask([session])}>
                  로그아웃
                </Button>
              </li>
            ))}
          </Rows>
          {few.length < sessions.length ? (
            <Button variant="ghost" size="sm" className={cn('self-start', ROW_BUTTON)} aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? '접기' : `${sessions.length - few.length}개 더 보기`}
            </Button>
          ) : null}
        </Section>
      ) : null}

      {group ? (
        <Section title="이 기기에서 연 앱">
          {device.apps.length ? (
            <ul className="grid gap-x-6 gap-y-2 rounded-lg border px-4 py-3.5 text-sm text-ink sm:grid-cols-2">
              {device.apps.map((app) => (
                <li key={app} className="wrap-anywhere">
                  {app}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-[13px] text-ink-2">기록이 없어요.</p>
          )}
        </Section>
      ) : null}

      {signOut.dialog}
      <ReportDialog open={reporting} about={{ what: `${device.name} · ${place} · ${formatDateTime(device.lastAt)}`, loginId }} onClose={() => setReporting(false)} />
    </Page>
  )
}

function Section({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-0.5">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
        {note ? <p className="text-[13px] break-keep text-ink-2">{note}</p> : null}
      </div>
      {children}
    </section>
  )
}

/** What to do about a device that has something wrong with it. This device itself only shows its risk below. */
function adviceOf(device: Device): string | null {
  if (!device.group || device.current) return null
  if (device.risk) return `${device.risk === 'risky' ? '위험 신호가 있었어요.' : '확인이 필요한 로그인이었어요.'} 본인이 아니라면 로그아웃하세요.`
  const days = unusedDays(device)
  return days ? `${days}일 동안 쓰지 않았어요. 더 쓰지 않는다면 로그아웃하세요.` : null
}

/** Ends all sign-ins of the device or one of them, after asking; then stays on what is left of it, or goes back to the list. */
function useSignOut(device: Device, id: string | null) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [ending, setEnding] = useState<DeviceSession[]>([])
  const all = ending.length === device.group?.sessions.length

  const end = useMutation({
    mutationFn: (sessions: DeviceSession[]) =>
      runBulk(sessions, endIfThere, {
        done: (n) => (n === 1 ? '로그아웃했어요.' : `로그인 ${n}개를 종료했어요.`),
        partial: (done, failed) => `로그인 ${done}개는 종료했지만 ${failed}개는 종료하지 못했어요.`,
        failed: '로그아웃하지 못했어요.',
      }),
    onSuccess: async ({ done }) => {
      const ended = new Set(done.map((session) => session.id))
      const left = (device.group?.sessions ?? []).filter((session) => !ended.has(session.id))
      // Moved before the list is read again, so the page never says that the device is gone.
      if (!left.length) await navigate({ to: '/security', search: { view: 'devices' } as never, replace: true })
      else if (id && ended.has(id)) await navigate({ to: '/security', search: { view: 'device', id: left[0]!.id } as never, replace: true })
    },
    onSettled: () => {
      setEnding([])
      return queryClient.invalidateQueries({ queryKey: devicesQuery.queryKey })
    },
  })

  const first = ending[0]
  const dialog = (
    <ConfirmDialog
      open={ending.length > 0}
      title={all ? '이 기기에서 로그아웃할까요?' : '이 로그인을 종료할까요?'}
      description={`바로 로그아웃되고 다시 로그인해야 해요. ${APPS_STAY}`}
      details={
        first
          ? [
              { label: '기기', value: device.name },
              { label: '위치', value: device.place || '알 수 없음' },
              ending.length > 1 ? { label: '로그인', value: `${ending.length}개` } : { label: '마지막 활동', value: formatDateTime(activeAt(first)) },
            ]
          : []
      }
      confirmLabel="로그아웃"
      pending={end.isPending}
      onConfirm={() => end.mutate(ending)}
      onCancel={() => setEnding([])}
    />
  )
  return { ask: setEnding, pending: end.isPending, dialog }
}

/** Trusting needs the same fresh password and second check as adding a factor. A trusted device leads to where that ends. */
function TrustButton({ group, trusted }: { group: SessionGroup; trusted: boolean }) {
  const queryClient = useQueryClient()
  const reverify = useReverification()
  const [target, setTarget] = useState<DeviceSession | null>(null)
  const trust = useMutation({
    mutationFn: (sessionId: string) => apiFetch('/api/security/trusted-devices/from-session', { method: 'POST', body: JSON.stringify({ sessionId }) }),
    onSuccess: async () => {
      toast.success('이 기기를 신뢰한 기기로 등록했어요. 로그인이 더 오래 유지돼요.')
      await Promise.all([queryClient.invalidateQueries({ queryKey: devicesQuery.queryKey }), queryClient.invalidateQueries({ queryKey: trustedDevicesQuery.queryKey })])
    },
    onError: (cause: unknown) => toast.error(cause instanceof Error && /[가-힣]/.test(cause.message) ? cause.message : '신뢰한 기기로 등록하지 못했어요.'),
    onSettled: () => setTarget(null),
  })
  const { trustable } = group

  if (trusted) {
    return (
      <Button variant="outline" className={ROW_BUTTON} asChild>
        <Link to="/security" search={{ view: 'trusted' } as never}>
          신뢰 관리
        </Link>
      </Button>
    )
  }
  return (
    <>
      {trustable ? (
        <Button variant="outline" className={ROW_BUTTON} disabled={trust.isPending} onClick={() => void reverify.ask(() => setTarget(trustable))}>
          이 기기 신뢰하기
        </Button>
      ) : null}
      {reverify.dialog}
      <ConfirmDialog
        open={target !== null}
        title="이 기기를 신뢰할까요?"
        description={
          group.risk
            ? `이 기기는 로그인할 때 위험 신호가 있었어요. 본인이 쓰는 기기가 확실할 때만 신뢰하세요. 봇, 변조, Tor, 차단된 IP로 확인된 기기는 신뢰할 수 없어요. ${TRUST_NOTE}`
            : TRUST_NOTE
        }
        details={
          target
            ? [
                { label: '기기', value: group.name },
                { label: '위치', value: <Flagged code={target.location?.country}>{fullPlace(target.location) || '알 수 없음'}</Flagged> },
                { label: 'IP', value: target.ipAddress ?? '알 수 없음' },
              ]
            : []
        }
        confirmLabel="신뢰하기"
        harmless
        pending={trust.isPending}
        onConfirm={() => target && trust.mutate(target.id)}
        onCancel={() => setTarget(null)}
      />
    </>
  )
}
