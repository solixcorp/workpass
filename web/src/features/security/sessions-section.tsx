import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDownIcon, LaptopIcon, MonitorSmartphoneIcon, SmartphoneIcon } from 'lucide-react'
import { useState, type ComponentProps, type ReactNode } from 'react'
import { cn } from 'cn'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PickCheckbox, PickSpacer, usePickRow } from '@/components/pick'
import { runBulk } from '@/components/selection-bar'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { formatDateTime, formatWhen } from '@/lib/format'
import { endIfThere, placeOf, sessionPick, sessionsQuery, TRUST_NOTE, type DeviceSession } from './lists'
import { useReverification } from './reverify'
import { ROW_BUTTON, Rows } from './row'
import { activeAt, deviceName, groupSessions, RISK_TEXT, signOutOthers, trustBlockedReason, type SessionGroup } from './sessions'

/** How many places show before "더 보기". */
const SHOWN = 5
/** The server lists no more sessions than this. */
const LISTED = 100

const TRUST_LABEL: Record<DeviceSession['trust']['level'], string> = {
  trusted: '안전',
  normal: '대체로 안전',
  review: '확인 필요',
  risky: '위험',
  unknown: '평가 없음',
}

type Ending = { name: string; place: string; sessions: DeviceSession[] }

export function SessionsSection() {
  const queryClient = useQueryClient()
  const [ending, setEnding] = useState<Ending | null>(null)
  const [endingOthers, setEndingOthers] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [all, setAll] = useState(false)
  const [trustTarget, setTrustTarget] = useState<DeviceSession | null>(null)
  const reverify = useReverification()
  const { data, isPending, error } = useQuery(sessionsQuery)

  const refresh = () => queryClient.invalidateQueries({ queryKey: sessionsQuery.queryKey })

  const revoke = useMutation({
    mutationFn: async ({ sessions }: Ending) => {
      if (sessions.length === 1) {
        await endIfThere(sessions[0]!)
        toast.success('로그인을 종료했어요.')
        return
      }
      await runBulk(sessions, endIfThere, {
        done: (n) => `로그인 ${n}개를 종료했어요.`,
        partial: (done, failed) => `로그인 ${done}개는 종료했지만 ${failed}개는 종료하지 못했어요.`,
        failed: '로그인을 종료하지 못했어요.',
      })
    },
    onError: () => toast.error('로그인을 종료하지 못했어요.'),
    onSettled: () => {
      setEnding(null)
      return refresh()
    },
  })

  const revokeOthers = useMutation({
    mutationFn: () =>
      signOutOthers(
        async () => {
          const result = await authClient.revokeOtherSessions()
          if (result.error) throw new Error(result.error.message ?? 'revoke failed')
        },
        async () => (await queryClient.fetchQuery({ ...sessionsQuery, staleTime: 0 })).filter((entry) => !entry.current).length,
      ),
    onSuccess: (left) => {
      if (left) toast.warning(`다른 로그인 ${left}개는 남아 있어요. 다시 시도하세요.`)
      else toast.success('다른 기기에서 모두 로그아웃했어요.')
    },
    onError: () => toast.error('다른 기기에서 로그아웃하지 못했어요.'),
    onSettled: () => {
      setEndingOthers(false)
      return refresh()
    },
  })

  // Trusting a device needs the same fresh password and second check as adding a factor.
  const startTrust = (entry: DeviceSession) => void reverify.ask(() => setTrustTarget(entry))

  const trust = useMutation({
    mutationFn: (sessionId: string) =>
      apiFetch('/api/security/trusted-devices/from-session', { method: 'POST', body: JSON.stringify({ sessionId }) }),
    onSuccess: async () => {
      toast.success('이 기기를 신뢰한 기기로 등록했어요. 30일 동안 유지돼요.')
      await Promise.all([refresh(), queryClient.invalidateQueries({ queryKey: ['security', 'trusted-devices'] })])
    },
    onError: (cause: unknown) =>
      toast.error(cause instanceof Error && /[가-힣]/.test(cause.message) ? cause.message : '신뢰한 기기로 등록하지 못했어요.'),
    onSettled: () => setTrustTarget(null),
  })

  const groups = data ? groupSessions(data) : []
  const shown = all ? groups : groups.slice(0, SHOWN)
  const others = (data ?? []).filter((entry) => !entry.current)

  const trustButton = (group: SessionGroup, label: string) => (
    <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={trust.isPending} onClick={() => startTrust(group.trustable!)}>
      {label}
    </Button>
  )
  const end = (group: SessionGroup, sessions: DeviceSession[]) => setEnding({ name: group.name, place: group.place, sessions })

  return (
    <section aria-labelledby="security-sessions" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h2 id="security-sessions" className="text-md font-semibold tracking-[-0.01em] text-ink">
          로그인된 기기
        </h2>
        {others.length ? (
          <Button variant="destructive-ghost" size="sm" className={ROW_BUTTON} disabled={revokeOthers.isPending} onClick={() => setEndingOthers(true)}>
            {revokeOthers.isPending ? <Spinner data-icon="inline-start" /> : null}
            다른 기기 모두 로그아웃
          </Button>
        ) : null}
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>로그인된 기기를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-40 rounded-lg" />
      ) : (
        <>
          <Rows data-pick-scope="sessions">
            {shown.map((group) => {
              const props = {
                group,
                expanded: expanded === group.key,
                onToggle: () => setExpanded(expanded === group.key ? null : group.key),
                action: group.current ? (
                  group.trustable ? (
                    trustButton(group, '신뢰하기')
                  ) : null
                ) : (
                  <Button variant="ghost" size="sm" className={ROW_BUTTON} disabled={revoke.isPending} onClick={() => end(group, group.sessions)}>
                    로그아웃
                  </Button>
                ),
                detail: (
                  <Detail
                    group={group}
                    trust={!group.current && group.trustable ? trustButton(group, '이 기기 신뢰하기') : null}
                    disabled={revoke.isPending}
                    onEnd={(session) => end(group, [session])}
                  />
                ),
              }
              // The session in use here is never picked: a bulk sign-out never takes the device you are on.
              return group.current ? <GroupRow key={group.key} {...props} pick={<PickSpacer />} /> : <PickGroupRow key={group.key} {...props} />
            })}
          </Rows>
          {groups.length > SHOWN ? (
            <Button variant="ghost" size="sm" className={cn('self-start', ROW_BUTTON)} aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? '접기' : `${groups.length - SHOWN}개 더 보기`}
            </Button>
          ) : null}
          {data.length >= LISTED ? (
            <p className="text-[13px] text-ink-3">최근에 시작한 로그인 {LISTED}개까지만 보여요. ‘다른 기기 모두 로그아웃’은 보이지 않는 것까지 끝내요.</p>
          ) : null}
        </>
      )}
      {reverify.dialog}
      <ConfirmDialog
        open={trustTarget !== null}
        title="이 기기를 신뢰할까요?"
        description={
          trustTarget && (trustTarget.trust.level === 'risky' || trustTarget.trust.level === 'review')
            ? `이 기기는 로그인할 때 위험 신호가 있었어요. 본인이 쓰는 기기가 확실할 때만 신뢰하세요. 봇, 변조, Tor, 차단된 IP로 확인된 기기는 신뢰할 수 없어요. ${TRUST_NOTE}`
            : TRUST_NOTE
        }
        details={
          trustTarget
            ? [
                { label: '기기', value: deviceName(trustTarget.label) },
                { label: '위치', value: placeOf(trustTarget.location) || '알 수 없음' },
                { label: 'IP', value: trustTarget.ipAddress ?? '알 수 없음' },
              ]
            : []
        }
        confirmLabel="신뢰하기"
        pending={trust.isPending}
        onConfirm={() => trustTarget && trust.mutate(trustTarget.id)}
        onCancel={() => setTrustTarget(null)}
      />
      <ConfirmDialog
        open={ending !== null}
        title={ending && ending.sessions.length > 1 ? `로그인 ${ending.sessions.length}개를 모두 종료할까요?` : '이 로그인을 종료할까요?'}
        description="바로 로그아웃되고 다시 로그인해야 해요. 앱에 이미 연결해 둔 로그인은 남을 수 있으니, 의심스러우면 ‘내 정보’에서 모든 세션을 종료하거나 앱 연결을 해제하세요."
        details={
          ending
            ? [
                { label: '기기', value: ending.name },
                { label: '위치', value: placeOf(ending.sessions[0]!.location) || ending.sessions[0]!.ipAddress || '알 수 없음' },
                { label: '마지막 활동', value: formatDateTime(activeAt(ending.sessions[0]!)) },
              ]
            : []
        }
        confirmLabel="종료"
        pending={revoke.isPending}
        onConfirm={() => ending && revoke.mutate(ending)}
        onCancel={() => setEnding(null)}
      />
      <ConfirmDialog
        open={endingOthers}
        title="다른 기기에서 모두 로그아웃할까요?"
        description="지금 쓰는 이 기기만 남고, 다른 기기는 모두 다시 로그인해야 해요. 앱에 이미 연결해 둔 로그인은 남을 수 있어요."
        details={[{ label: '다른 로그인', value: `${others.length}개${(data?.length ?? 0) >= LISTED ? ' 이상' : ''}` }]}
        confirmLabel="모두 로그아웃"
        pending={revokeOthers.isPending}
        onConfirm={() => revokeOthers.mutate()}
        onCancel={() => setEndingOthers(false)}
      />
    </section>
  )
}

type GroupRowProps = {
  group: SessionGroup
  expanded: boolean
  onToggle: () => void
  action: ReactNode
  detail: ReactNode
}

function PickGroupRow(props: GroupRowProps) {
  const id = sessionPick(props.group.key)
  const pick = usePickRow(id)
  return <GroupRow {...props} row={pick} pick={<PickCheckbox id={id} label={`${props.group.name} ${props.group.place}`} />} />
}

function GroupRow({ group, expanded, onToggle, action, detail, pick, row }: GroupRowProps & { pick: ReactNode; row?: ComponentProps<'li'> }) {
  const Icon = /알 수 없는/.test(group.name) ? MonitorSmartphoneIcon : /iOS|Android/i.test(group.name) ? SmartphoneIcon : LaptopIcon
  const detailId = `session-${group.sessions[0]!.id}`
  return (
    <li {...row} className="flex flex-col">
      <div className="flex items-center gap-3 px-4 py-2.5">
        <span data-pick-cell="" className="flex w-[18px] shrink-0 justify-center">
          {pick}
        </span>
        <Icon aria-hidden="true" className="size-4 shrink-0 text-ink-2 max-sm:hidden" />
        <button
          type="button"
          aria-expanded={expanded}
          aria-controls={expanded ? detailId : undefined}
          onClick={onToggle}
          className="flex min-h-10 min-w-0 flex-1 items-center gap-2 rounded-md text-left outline-none focus-visible:shadow-(--focus-ring)"
        >
          <span className="flex min-w-0 flex-1 flex-col">
            <span className="flex flex-wrap items-center gap-x-2 text-sm font-medium text-ink">
              {group.name}
              {group.current ? <Badge variant="secondary">이 기기</Badge> : null}
              {group.trusted ? <Badge variant="outline">신뢰함</Badge> : null}
              {group.sessions.length > 1 ? <span className="text-[13px] font-normal text-ink-3">로그인 {group.sessions.length}개</span> : null}
            </span>
            <span className="text-[13px] break-keep text-ink-2">
              {group.place || '위치 알 수 없음'} · {group.current ? '지금 사용 중' : formatWhen(group.lastActive)}
            </span>
            {group.risk ? (
              <span className={cn('text-[13px] break-keep', group.risk === 'risky' ? 'text-danger-text' : 'text-warn-text')}>{RISK_TEXT[group.risk]}</span>
            ) : null}
          </span>
          <ChevronDownIcon aria-hidden="true" className={cn('size-3.5 shrink-0 text-ink-3', expanded && 'rotate-180')} />
        </button>
        {action}
      </div>
      {expanded ? <div id={detailId}>{detail}</div> : null}
    </li>
  )
}

/** The address, the exact times and each sign-in of one row, and whether the device can be trusted. */
function Detail({ group, trust, disabled, onEnd }: { group: SessionGroup; trust: ReactNode; disabled: boolean; onEnd: (session: DeviceSession) => void }) {
  const newest = group.sessions[0]!
  const reason = trustBlockedReason(group)
  const many = group.sessions.length > 1
  return (
    <div className="flex flex-col gap-2.5 pr-4 pb-3 pl-[46px] text-[13px] sm:pl-[74px]">
      <dl className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
        <dt className="text-ink-3">위치</dt>
        <dd className="wrap-anywhere text-ink">{placeOf(newest.location) || '알 수 없음'}</dd>
        {many ? null : (
          <>
            <dt className="text-ink-3">IP</dt>
            <dd className="wrap-anywhere text-ink">{newest.ipAddress ?? '알 수 없음'}</dd>
            <dt className="text-ink-3">마지막 활동</dt>
            <dd className="text-ink">{formatDateTime(activeAt(newest))}</dd>
            <dt className="text-ink-3">로그인</dt>
            <dd className="text-ink">{formatDateTime(newest.createdAt)}</dd>
          </>
        )}
        {newest.trust.level !== 'unknown' ? (
          <>
            <dt className="text-ink-3">위험 평가</dt>
            <dd className="text-ink">
              {TRUST_LABEL[newest.trust.level]} (안전 점수 {newest.trust.score}/100)
            </dd>
          </>
        ) : null}
      </dl>
      {many ? (
        <ul className="flex max-h-72 flex-col divide-y overflow-y-auto rounded-md border">
          {group.sessions.map((session) => (
            <li key={session.id} className="flex items-center gap-3 py-1 pr-1 pl-3">
              <span className="min-w-0 flex-1 wrap-anywhere">
                <span className="text-ink">{formatDateTime(activeAt(session))}</span>
                <span className="text-ink-3"> · {session.ipAddress ?? 'IP 없음'}</span>
              </span>
              <Button
                variant="ghost"
                size="sm"
                className={ROW_BUTTON}
                disabled={disabled}
                aria-label={`${formatDateTime(activeAt(session))} 로그인 종료`}
                onClick={() => onEnd(session)}
              >
                로그아웃
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      {trust ? <div>{trust}</div> : reason ? <p className="break-keep text-ink-2">{reason}</p> : null}
    </div>
  )
}
