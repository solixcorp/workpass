import { DisclosureSummary } from '@/components/disclosure-summary'
import { ConfirmAction, ConfirmDialog } from '@/components/confirm-dialog'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckIcon, ChevronRightIcon, LogOutIcon, ShieldIcon } from 'lucide-react'
import { toast } from 'sonner'
import { useEffect, useState, type ReactNode } from 'react'
import { TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Flagged } from '@/components/country-flag'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatDay, formatWhen } from '@/lib/format'
import { clearPicks, usePicked, useSelectAll } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { Link } from '@tanstack/react-router'
import { IpAddress } from '@/features/network/ip-address'
import { notableFlags, shortSummary } from '@/features/network/labels'
import type { AddressSnapshot } from '@/features/network/types'
import { countryName, countryOf, namedPlace } from '@/features/security/sessions'
import { serverText } from '../people-data'
import { ListPickHead, ListRow } from '../pickable'
import { UserMfaDialog } from '../user-mfa-dialog'
import { Controls, Fact, Facts, Failed, Loading, More, MORE, Nothing, PICKABLE, Section, Under, useUserData } from './shared'

type Devices = {
  /** One per browser (`key`), or for sign-ins from before browsers were told apart, per OS and browser. */
  devices: Array<{ key?: string; label: string; lastAt: string; location: string | null; ip: string | null; count: number; digests: string[] }>
  sessions: Array<{ id: string; ip: string | null; device: string; createdAt: string; expiresAt: string; current?: boolean }>
  trusted: Array<{ id: string; label: string; createdAt: string; lastSeenAt: string; expiresAt: string; revokedAt: string | null }>
  logins: Array<{ id: string; at: string; ip: string | null; device: string; method: string | null; location: string | null; reported: boolean }>
  reports: Array<{ id: string; loginId: string | null; createdAt: string; status: string }>
  fingerprints: Array<{
    id: string
    at: string
    visitorDigest: string
    networkDigest: string | null
    countryCode: string | null
    latitude: number | null
    longitude: number | null
    geoSource: string | null
    action: string | null
    reasons: string[]
    signals: Record<string, unknown> | null
    level: 'trusted' | 'normal' | 'review' | 'risky' | 'unknown'
    score: number
  }>
}

const TRUST_LABEL: Record<Devices['fingerprints'][number]['level'], string> = {
  trusted: '안전',
  normal: '대체로 안전',
  review: '확인 필요',
  risky: '위험',
  unknown: '평가 없음',
}

const METHODS: Record<string, string> = { password: '비밀번호', passkey: '패스키', email: '이메일 코드', sms: '문자 코드' }

type Fingerprint = Devices['fingerprints'][number]

const REASON_TEXT: Record<string, string> = {
  incognito_detected: '시크릿 모드 (참고용)',
  developer_tools_detected: '개발자 도구 (참고용)',
  untrusted_device: '등록하지 않은 기기',
  vpn_detected: 'VPN',
  proxy_detected: '프록시',
  privacy_settings_detected: '개인정보 보호 설정',
  rare_device_detected: '드문 기기',
  high_activity_device_detected: '활동이 많은 기기',
  simulator_detected: '시뮬레이터',
  datacenter_ip_detected: '데이터센터 IP',
  low_identification_confidence: '식별 신뢰도 낮음',
  bot_detected: '봇',
  tampering_detected: '변조',
  tor_network_detected: 'Tor',
  ip_blocklisted: '차단 목록 IP',
  virtual_machine_detected: '가상 머신',
  suspect_score_threshold: '의심 점수 초과',
  impossible_travel: '이동 불가능한 위치 변화',
  history_distance_exceeded: '평소 위치에서 멀리 떨어짐',
  geo_position_unavailable: '위치 확인 불가',
  rapid_network_change: '짧은 시간에 네트워크 바뀜',
  rapid_device_change: '짧은 시간에 기기 바뀜',
  rapid_device_and_country_change: '짧은 시간에 기기와 국가가 모두 바뀜',
}

const SIGNAL_LABELS: Array<[string, string]> = [
  ['bot', '봇'], ['tampering', '변조'], ['vpn', 'VPN'], ['proxy', '프록시'], ['incognito', '시크릿 모드'],
  ['developerTools', '개발자 도구'], ['privacySettings', '개인정보 보호 설정'], ['virtualMachine', '가상 머신'],
  ['simulator', '시뮬레이터'], ['rareDevice', '드문 기기'], ['highActivityDevice', '활동 많은 기기'],
  ['torNode', 'Tor'], ['attackSource', '공격 IP 목록'], ['datacenterIp', '데이터센터 IP'],
]

function suspectLabel(score: number): { text: string; tone: 'secondary' | 'outline' | 'destructive' } {
  if (score <= 30) return { text: '낮음', tone: 'secondary' }
  if (score <= 70) return { text: '보통', tone: 'outline' }
  return { text: '높음', tone: 'destructive' }
}

function FingerprintDetail({ entry }: { entry: Fingerprint }) {
  const signals = entry.signals ?? {}
  const suspect = typeof signals.suspectScore === 'number' ? signals.suspectScore : null
  const confidence = typeof signals.confidence === 'number' ? signals.confidence : null
  return (
    <div className="flex flex-col gap-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={entry.level === 'risky' ? 'destructive' : 'secondary'}>{TRUST_LABEL[entry.level]}</Badge>
        {entry.level !== 'unknown' ? (
          <span className="text-ink-2 tabular-nums" title="Fingerprint Pro 의심 점수(Suspect Score)를 뒤집은 값이에요. 100 − 의심 점수.">
            안전 점수 {entry.score}/100
          </span>
        ) : null}
        <span className="text-ink-2">판정 {entry.action ?? '기록 없음'}</span>
        {suspect !== null ? (
          <Badge variant={suspectLabel(suspect).tone}>Fingerprint 의심 점수 {suspect} · {suspectLabel(suspect).text}</Badge>
        ) : null}
        {confidence !== null ? <span className="text-ink-2 tabular-nums">식별 신뢰도 {Math.round(confidence * 100)}%</span> : null}
      </div>
      {entry.reasons.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {entry.reasons.map((reason) => (
            <Badge key={reason} variant="outline">{REASON_TEXT[reason] ?? reason}</Badge>
          ))}
        </div>
      ) : null}
      <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 sm:grid-cols-3">
        {SIGNAL_LABELS.map(([key, label]) => {
          const value = signals[key]
          const on = value === true || (key === 'bot' && value !== undefined && value !== 'not_detected' && value !== null)
          return (
            <div key={key} className="flex items-center justify-between gap-2 border-b py-1">
              <span className="text-ink-2">{label}</span>
              <span className={on ? 'font-medium text-ink' : 'text-ink-3'}>{on ? '감지' : '없음'}</span>
            </div>
          )
        })}
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <dt className="text-ink-3">시각</dt><dd className="tabular-nums">{formatDateTime(entry.at)}</dd>
        <dt className="text-ink-3">국가</dt><dd>{entry.countryCode ? <Flagged code={entry.countryCode}>{countryName(entry.countryCode)}</Flagged> : '-'}</dd>
        <dt className="text-ink-3">위치</dt>
        <dd className="tabular-nums">{entry.latitude === null ? '-' : `${entry.latitude}, ${entry.longitude} (${entry.geoSource ?? '출처 미상'})`}</dd>
        <dt className="text-ink-3">기기 해시</dt><dd className="break-all font-mono">{entry.visitorDigest}</dd>
        <dt className="text-ink-3">네트워크 해시</dt><dd className="break-all font-mono">{entry.networkDigest ?? '-'}</dd>
      </dl>
      <details>
        <DisclosureSummary className="text-[13px] text-ink-2 transition-colors hover:text-ink">원본 신호 전체</DisclosureSummary>
        <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-tint p-3 font-mono text-xs">
          {JSON.stringify({ action: entry.action, reasons: entry.reasons, signals: entry.signals }, null, 2)}
        </pre>
      </details>
    </div>
  )
}

function FingerprintDialog({ entry, onClose }: { entry: Fingerprint | null; onClose: () => void }) {
  return (
    <Dialog open={entry !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>기기 지문 상세</DialogTitle>
          <DialogDescription>로그인 순간 기록한 기기 판정과 지문 신호예요.</DialogDescription>
        </DialogHeader>
        {entry ? <FingerprintDetail entry={entry} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function DeviceFingerprintsDialog({
  device,
  fingerprints,
  onClose,
  onOpen,
}: {
  device: Devices['devices'][number] | null
  fingerprints: Fingerprint[]
  onClose: () => void
  onOpen: (entry: Fingerprint) => void
}) {
  const matching = device ? fingerprints.filter((entry) => device.digests.includes(entry.visitorDigest)) : []
  return (
    <Dialog open={device !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{device?.label ?? '기기'}</DialogTitle>
          <DialogDescription>이 기기로 로그인할 때 기록한 지문 판정이에요.</DialogDescription>
        </DialogHeader>
        {matching.length === 0 ? (
          <Nothing>이 기기에서 기록된 지문이 없어요. 기기 확인이 켜진 뒤 로그인하면 쌓여요.</Nothing>
        ) : (
          <div className="flex flex-col gap-2">
            {matching.map((entry) => (
              <button
                key={entry.id}
                type="button"
                className="flex items-center justify-between gap-3 rounded-md border px-3 py-2.5 text-left transition-colors hover:bg-surface-2"
                onClick={() => onOpen(entry)}
              >
                <span className="flex flex-col gap-0.5">
                  <span className="text-sm text-ink tabular-nums">{formatDateTime(entry.at)}</span>
                  <span className="text-[13px] text-ink-2">
                    {entry.reasons.length > 0 ? entry.reasons.map((reason) => REASON_TEXT[reason] ?? reason).join(' · ') : '특이 신호 없음'}
                  </span>
                </span>
                <span className="flex items-center gap-2">
                  <Badge variant={entry.level === 'risky' ? 'destructive' : 'secondary'}>{TRUST_LABEL[entry.level]}</Badge>
                  <span className="text-xs text-ink-3 tabular-nums">{entry.score}/100</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** Long histories show their newest few; the rest come on request. */
const SHOWN = 5

/** "가정용 · KT", "VPN 의심 · 데이터센터 · Amazon": what was known of a sign-in's address then. */
function AddressNote({ snapshot, className }: { snapshot: AddressSnapshot | undefined; className?: string }) {
  const text = shortSummary(snapshot)
  if (!text) return null
  return <span className={`${className ?? ''} ${notableFlags(snapshot?.flags).length ? 'text-danger-text' : 'text-ink-3'}`}>{text}</span>
}

export function DevicesTab({ id, canEnd }: { id: string; canEnd: boolean }) {
  const queryClient = useQueryClient()
  const { superAdmin } = useAdminAccess()
  const caution = `이 사용자의 앱 로그인 상태와 토큰은 그대로 남을 수 있어요. 계정이 도용된 것 같다면 모든 세션을 종료하고 ${superAdmin ? '계정을 비활성화하세요' : '최고 관리자에게 알리세요'}. 아래 세션이 맞는지 확인하세요.`
  const [openDevice, setOpenDevice] = useState<Devices['devices'][number] | null>(null)
  const [openEntry, setOpenEntry] = useState<Fingerprint | null>(null)
  const query = useUserData<Devices>(id, 'devices')
  // What was known of each sign-in's address then (src/network/routes.ts); the rows show without it.
  const networks = useUserData<{ networks: Record<string, AddressSnapshot> }>(id, 'sign-in-networks').data?.networks ?? {}
  const revoke = useMutation({
    mutationFn: (sessionId: string) => apiFetch(`/api/admin/users/${id}/sessions/${sessionId}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('세션을 종료했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', id] })
    },
    onError: (error) => toast.error(serverText(error, '세션을 종료하지 못했어요.')),
  })

  // Picking: end several of the person's sessions at once. The session you are using yourself
  // (when this is your own account) cannot be picked, as it cannot be ended one by one either.
  const picks = usePicked()
  const [bulkOpen, setBulkOpen] = useState(false)
  const loaded = query.data?.sessions
  const [sessionLimit, setSessionLimit] = useState(SHOWN)
  const [loginLimit, setLoginLimit] = useState(SHOWN)
  const [printLimit, setPrintLimit] = useState(SHOWN)
  const endable = (loaded ?? []).filter((session) => !session.current)
  // Only what is on screen is picked; "모든 세션 종료" in the ⋯ menu takes them all.
  const ids = (loaded ?? []).slice(0, sessionLimit).filter((session) => !session.current).map((session) => session.id)
  useSelectAll(() => (canEnd ? ids : []))
  usePrunePicks(loaded ? ids : undefined)
  useEffect(() => clearPicks, [])
  const chosen = endable.filter((session) => picks.has(session.id))

  const bulkRevoke = useMutation({
    mutationFn: (targets: typeof chosen) =>
      runBulk(targets, (session) => apiFetch(`/api/admin/users/${id}/sessions/${session.id}`, { method: 'DELETE' }), {
        done: (n) => `세션 ${n}개를 종료했어요.`,
        partial: (done, failed) => `세션 ${done}개는 종료했지만 ${failed}개는 종료하지 못했어요.`,
        failed: '세션을 종료하지 못했어요.',
      }),
    onSuccess: (run) => {
      if (!run.failed.length) clearPicks()
      setBulkOpen(false)
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', id] }),
  })

  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="기기" />
  const { devices, sessions, trusted, logins, reports, fingerprints } = query.data
  const now = Date.now()
  return (
    <div className="flex flex-col gap-8">
      <Section title="열려 있는 세션" count={sessions.length} about={!sessions.length ? undefined : canEnd ? '종료한 기기는 다시 로그인해야 해요.' : '지금 로그인해 둔 기기예요.'}>
        {sessions.length === 0 ? (
          <Nothing>열려 있는 세션이 없어요.</Nothing>
        ) : (
          <Table className={PICKABLE}>
            <TableHeader>
              <TableRow>
                <ListPickHead pickable={canEnd} ids={ids} label="종료할 수 있는 세션 모두 선택" />
                <TableHead>기기</TableHead>
                <TableHead className="max-md:hidden">IP</TableHead>
                <TableHead className="max-md:hidden">시작</TableHead>
                <TableHead className="max-md:hidden">만료</TableHead>
                {canEnd ? <TableHead className="w-20" /> : null}
              </TableRow>
            </TableHeader>
            <TableBody>
              {sessions.slice(0, sessionLimit).map((session) => {
                const cells = (
                  <>
                    <TableCell className="font-medium whitespace-normal">
                      {session.device}
                      {session.current ? <Badge variant="outline" className="ml-2">지금 쓰는 세션</Badge> : null}
                      <Under parts={[`${formatWhen(session.createdAt)} 시작`, `${formatDay(session.expiresAt)} 만료`]} />
                      <span className="mt-0.5 block text-xs font-normal text-ink-2 md:hidden"><IpAddress ip={session.ip} /></span>
                    </TableCell>
                    <TableCell className="text-ink-2 max-md:hidden"><IpAddress ip={session.ip} /></TableCell>
                    <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(session.createdAt)}>{formatWhen(session.createdAt)}</TableCell>
                    <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(session.expiresAt)}>{formatDay(session.expiresAt)}</TableCell>
                    {canEnd ? (
                      <TableCell className="text-right">
                        <ConfirmAction
                          title="이 사용자의 세션을 종료할까요?"
                          description={`그 기기는 바로 로그아웃돼요. ${caution}`}
                          details={[{ label: 'IP', value: session.ip ?? '알 수 없음' }, { label: '시작', value: formatDateTime(session.createdAt) }, { label: '만료', value: formatDateTime(session.expiresAt) }]}
                          confirmLabel="종료"
                          onConfirm={() => revoke.mutate(session.id)}
                        >
                          <Button variant="destructive-ghost" size="sm" disabled={session.current || revoke.isPending || bulkRevoke.isPending}>
                            종료
                          </Button>
                        </ConfirmAction>
                      </TableCell>
                    ) : null}
                  </>
                )
                return session.current ? (
                  <TableRow key={session.id}>
                    {canEnd ? <TableCell className="w-10 pr-0" /> : null}
                    {cells}
                  </TableRow>
                ) : (
                  <ListRow key={session.id} pickable={canEnd} id={session.id} label={`${session.device} 세션`}>
                    {cells}
                  </ListRow>
                )
              })}
            </TableBody>
          </Table>
        )}
        <More total={sessions.length} shown={sessionLimit} onMore={() => setSessionLimit(sessionLimit + MORE)} />
      </Section>

      <Section title="로그인한 기기" count={devices.length} about={devices.length ? '기기를 누르면 그때의 위험 판정이 열려요.' : undefined}>
        {devices.length === 0 ? (
          <Nothing>로그인 기록이 없어요.</Nothing>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>기기</TableHead>
                <TableHead className="max-md:hidden">마지막 로그인</TableHead>
                <TableHead className="max-md:hidden">위치</TableHead>
                <TableHead className="max-md:hidden">로그인 횟수</TableHead>
                <TableHead className="w-8" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {devices.map((device) => (
                <TableRow
                  key={device.key ?? device.label}
                  className="cursor-pointer"
                  tabIndex={0}
                  onClick={() => setOpenDevice(device)}
                  onKeyDown={(event) => event.key === 'Enter' && setOpenDevice(device)}
                >
                  <TableCell className="font-medium whitespace-normal">
                    {device.label}
                    <Under parts={[formatWhen(device.lastAt), device.location ?? (device.ip ? null : '위치 알 수 없음'), `${device.count}번 로그인`]} />
                    {device.ip ? <span className="mt-0.5 block text-xs font-normal text-ink-2 md:hidden"><IpAddress ip={device.ip} /></span> : null}
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(device.lastAt)}>{formatWhen(device.lastAt)}</TableCell>
                  <TableCell className="whitespace-normal text-ink-2 max-md:hidden">
                    {device.location ?? (device.ip ? null : '알 수 없음')}
                    {device.ip ? <span className={device.location ? 'block text-xs' : undefined}><IpAddress ip={device.ip} /></span> : null}
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums max-md:hidden">{device.count}</TableCell>
                  <TableCell>
                    <ChevronRightIcon aria-hidden="true" className="ml-auto text-ink-3" />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>

      <Section title="신뢰한 기기" count={trusted.length} about={trusted.length ? '여기서는 2차 인증을 다시 묻지 않아요.' : undefined}>
        {trusted.length === 0 ? (
          <Nothing>아직 없어요.</Nothing>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>기기</TableHead>
                <TableHead className="max-md:hidden">마지막 사용</TableHead>
                <TableHead className="max-md:hidden">만료</TableHead>
                <TableHead className="w-24">상태</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {trusted.map((device) => {
                const active = !device.revokedAt && Date.parse(device.expiresAt) > now
                return (
                  <TableRow key={device.id}>
                    <TableCell className="font-medium whitespace-normal">
                      {device.label}
                      <Under parts={[`마지막 사용 ${formatWhen(device.lastSeenAt)}`, `${formatDay(device.expiresAt)} 만료`]} />
                    </TableCell>
                    <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(device.lastSeenAt)}>{formatWhen(device.lastSeenAt)}</TableCell>
                    <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(device.expiresAt)}>{formatDay(device.expiresAt)}</TableCell>
                    <TableCell>{active ? <Badge variant="secondary">사용 중</Badge> : <Badge variant="outline">{device.revokedAt ? '해제됨' : '만료됨'}</Badge>}</TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Section>

      <Section
        title="로그인 기록"
        count={logins.length}
        about={reports.length ? `사용자가 의심스럽다고 신고한 로그인이 ${reports.length}건 있어요.` : logins.length ? '최근 100건까지, 180일 동안 보관해요.' : undefined}
      >
        {logins.length === 0 ? (
          <Nothing>로그인 기록이 없어요.</Nothing>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>기기</TableHead>
                <TableHead className="max-md:hidden">시각</TableHead>
                <TableHead className="max-md:hidden">방식</TableHead>
                <TableHead className="max-md:hidden">위치</TableHead>
                <TableHead className="max-md:hidden">IP</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {logins.slice(0, loginLimit).map((login) => (
                <TableRow key={login.id}>
                  <TableCell className="font-medium whitespace-normal">
                    <Link to="/admin/users/$id/sign-ins/$loginId" params={{ id, loginId: login.id }} className="underline-offset-4 hover:underline max-md:inline-block max-md:py-2">
                      {login.device}
                    </Link>
                    {login.reported ? <Badge variant="destructive" className="ml-2">신고됨</Badge> : null}
                    <Under parts={[formatWhen(login.at), METHODS[login.method ?? ''] ?? login.method, login.location ? namedPlace(login.location) : '위치 알 수 없음']} />
                    <span className="mt-0.5 flex flex-wrap gap-x-2.5 text-xs font-normal text-ink-2 md:hidden">
                      <IpAddress ip={login.ip} />
                      <AddressNote snapshot={networks[login.id]} />
                    </span>
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(login.at)}>{formatWhen(login.at)}</TableCell>
                  <TableCell className="text-ink-2 max-md:hidden">{METHODS[login.method ?? ''] ?? login.method ?? '—'}</TableCell>
                  <TableCell className="whitespace-normal text-ink-2 max-md:hidden">{login.location ? <Flagged code={countryOf(login.location)}>{namedPlace(login.location)}</Flagged> : '알 수 없음'}</TableCell>
                  <TableCell className="text-ink-2 max-md:hidden">
                    <IpAddress ip={login.ip} />
                    <AddressNote snapshot={networks[login.id]} className="block text-xs" />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <More total={logins.length} shown={loginLimit} onMore={() => setLoginLimit(loginLimit + MORE)} />
      </Section>

      <details className="group">
        <DisclosureSummary className="text-sm text-ink-2 transition-colors hover:text-ink">고급: 기기 판정 기록 {fingerprints.length}건</DisclosureSummary>
        <div className="flex flex-col gap-2.5 pt-1">
          <p className="text-[13px] text-ink-2">로그인할 때의 신호와 판정이에요. 30일 동안 보관해요.</p>
            {fingerprints.length === 0 ? (
              <Nothing>기록된 기기 지문이 없어요.</Nothing>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>시각</TableHead>
                    <TableHead>판정</TableHead>
                    <TableHead className="max-md:hidden">기기 해시</TableHead>
                    <TableHead className="max-md:hidden">네트워크 해시</TableHead>
                    <TableHead className="max-md:hidden">국가</TableHead>
                    <TableHead>상세</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {fingerprints.slice(0, printLimit).map((entry) => (
                    <TableRow key={entry.id}>
                      <TableCell className="whitespace-nowrap text-ink-2 tabular-nums" title={formatDateTime(entry.at)}>{formatWhen(entry.at)}</TableCell>
                      <TableCell className="whitespace-nowrap">
                        <Badge variant={entry.level === 'risky' ? 'destructive' : 'secondary'}>{TRUST_LABEL[entry.level]}</Badge>
                        {entry.level !== 'unknown' ? <span className="ml-2 text-ink-2 tabular-nums">{entry.score}/100</span> : null}
                      </TableCell>
                      <TableCell className="font-mono text-xs max-md:hidden">{entry.visitorDigest.slice(0, 12)}</TableCell>
                      <TableCell className="font-mono text-xs max-md:hidden">{entry.networkDigest?.slice(0, 12) ?? '-'}</TableCell>
                      <TableCell className="max-md:hidden">{entry.countryCode ? <Flagged code={entry.countryCode}>{countryName(entry.countryCode)}</Flagged> : '-'}</TableCell>
                      <TableCell className="text-xs whitespace-normal md:min-w-64">
                        <button
                          type="button"
                          className="text-left text-ink-2 underline-offset-4 transition-colors hover:text-ink hover:underline"
                          onClick={() => setOpenEntry(entry)}
                        >
                          {entry.action ?? '판정 기록 없음'}
                          {entry.reasons.length > 0 ? ` · ${entry.reasons.map((reason) => REASON_TEXT[reason] ?? reason).join(', ')}` : ''}
                        </button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            <More total={fingerprints.length} shown={printLimit} onMore={() => setPrintLimit(printLimit + MORE)} />
        </div>
      </details>

      <DeviceFingerprintsDialog device={openDevice} fingerprints={fingerprints} onClose={() => setOpenDevice(null)} onOpen={setOpenEntry} />
      <FingerprintDialog entry={openEntry} onClose={() => setOpenEntry(null)} />

      <ConfirmDialog
        open={bulkOpen}
        title={`세션 ${chosen.length}개를 종료할까요?`}
        description={`고른 기기는 바로 로그아웃돼요. ${caution}`}
        details={[
          {
            label: '세션',
            value: (
              <TargetList
                items={chosen.map((session) => ({
                  key: session.id,
                  label: (
                    <>
                      {session.device} <span className="text-ink-3">{session.ip ?? 'IP 알 수 없음'}</span>
                    </>
                  ),
                }))}
              />
            ),
          },
        ]}
        confirmLabel="종료"
        pending={bulkRevoke.isPending}
        onConfirm={() => bulkRevoke.mutate(chosen)}
        onCancel={() => setBulkOpen(false)}
      />
      <SelectionDock count={chosen.length}>
        <SelectionBar count={chosen.length} label="고른 세션" onClear={clearPicks}>
          <BarButton
            icon={LogOutIcon}
            label="세션 종료"
            hotkey={DELETE_KEY}
            danger
            disabled={bulkRevoke.isPending || revoke.isPending}
            onClick={() => setBulkOpen(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </div>
  )
}

type Authenticators = {
  password: { set: boolean; changedAt: string | null }
  passkeys: Array<{ id: string; name: string | null; createdAt: string; deviceType: string | null }>
  totp: boolean
  otp: boolean
  hardwareTokens: Array<{ id: string; label: string; createdAt: string }>
}

const none = <span className="text-ink-3">없음</span>

/** Set up, and since when: the check marks it among the ones that are not. */
function Ready({ children }: { children: ReactNode }) {
  return (
    <span className="flex items-start gap-1.5">
      <CheckIcon aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-ok" />
      <span className="min-w-0">{children}</span>
    </span>
  )
}

/** Things registered under one method, each with the day it was added. */
function Registered({ items }: { items: Array<{ id: string; name: string; createdAt: string }> }) {
  if (!items.length) return none
  return (
    <span className="flex flex-col gap-1.5">
      {items.map((item) => (
        <Ready key={item.id}>
          {item.name} <span className="ml-1 whitespace-nowrap text-ink-2" title={formatDateTime(item.createdAt)}>{formatDay(item.createdAt)} 등록</span>
        </Ready>
      ))}
    </span>
  )
}

export function AuthenticatorsTab({ id, name, email, canManage }: { id: string; name: string; email: string; canManage: boolean }) {
  const query = useUserData<Authenticators>(id, 'authenticators')
  const [manage, setManage] = useState(false)
  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="인증 수단" />
  const { password, passkeys, totp, otp, hardwareTokens } = query.data
  return (
    <section className="flex flex-col gap-4">
      <h2 className="sr-only">인증 수단</h2>
      {canManage ? (
        <Controls about="2차 인증을 초기화하거나 보안 토큰을 연결해요.">
          <Button variant="outline" size="sm" onClick={() => setManage(true)}>
            <ShieldIcon data-icon="inline-start" />
            2차 인증 관리
          </Button>
        </Controls>
      ) : null}
      <Facts>
        <Fact label="비밀번호">
          {password.set ? <Ready>{password.changedAt ? `${formatDay(password.changedAt)} 설정` : '설정됨'}</Ready> : <span className="text-ink-3">아직 설정하지 않았어요</span>}
        </Fact>
        <Fact label="패스키">
          <Registered items={passkeys.map((key) => ({ id: key.id, name: key.name || '이름 없는 패스키', createdAt: key.createdAt }))} />
        </Fact>
        <Fact label="인증 앱">{totp ? <Ready>등록됨</Ready> : none}</Fact>
        <Fact label="이메일·문자 코드">{otp ? <Ready>사용 중</Ready> : none}</Fact>
        <Fact label="보안 토큰">
          <Registered items={hardwareTokens.map((token) => ({ id: token.id, name: token.label, createdAt: token.createdAt }))} />
        </Fact>
      </Facts>
      <UserMfaDialog user={manage ? { id, name, email } : null} onClose={() => setManage(false)} />
    </section>
  )
}
