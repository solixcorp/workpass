import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CopyIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { toast } from 'sonner'
import { Flagged } from '@/components/country-flag'
import { DisclosureSummary } from '@/components/disclosure-summary'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { IpAddress } from '@/features/network/ip-address'
import { countryName, typeLabel } from '@/features/network/labels'
import { namedPlace } from '@/features/security/sessions'
import { apiFetch } from '@/lib/api'
import { formatExact } from '@/lib/format'
import { requestFailureOf } from '@/lib/trace-search'
import { AuditEventOrigin } from './event-parts'
import { auditHeading, auditSummary, KNOWN_DEVICE_LABELS, placeOf, RESOURCE_KIND_LABELS, resourceText, type AuditEvent, type Person, type PriorUse } from './types'

const EMPTY = '기록 없음'
const RESULT = { success: '성공', failure: '실패', started: '시작' }
const KINDS = { phone: '휴대폰', tablet: '태블릿', computer: '컴퓨터' }
const METHODS: Record<string, string> = { password: '비밀번호', passkey: '패스키', email: '이메일 코드', sms: '문자 코드', saml: 'SAML 로그인', oidc: '외부 계정 로그인', x509: '인증서', totp: '인증 앱', push: '휴대폰 승인', hotp: '보안 토큰', duo: 'Duo', otp: '일회용 코드', backup_code: '복구 코드' }
const SIGNALS: Record<string, string> = {
  vpn: 'VPN', proxy: '프록시', bot: '자동화 브라우저', incognito: '시크릿 모드', tampering: '브라우저 변조',
  developerTools: '개발자 도구', virtualMachine: '가상 머신', torNode: '토르 접속', datacenter: '데이터 센터',
  rareDevice: '드문 기기', privacySettings: '개인정보 보호 설정', attackSource: '공격 출처로 보고된 주소',
  antiDetectBrowser: '식별 회피 브라우저', highActivity: '활동량이 많은 기기', suspectScore: '의심 점수',
  emailSpam: '스팸 발송 신고', visitorFound: '기존 방문 확인', confidence: '기기 식별 신뢰도', vpnConfidence: 'VPN 판정 신뢰도',
  vpnOriginCountry: 'VPN 사용 전 추정 국가', vpnOriginTimezone: 'VPN 사용 전 추정 시간대', proxyConfidence: '프록시 판정 신뢰도',
  proxyType: '프록시 종류', proxyProvider: '프록시 제공자', tamperingConfidence: '변조 판정 신뢰도',
}
const SNAPSHOT_FLAGS = { vpn: 'VPN', proxy: '프록시', tor: '토르', datacenter: '데이터 센터', abuser: '악용 신고', mobile: '휴대폰 회선' }
const CONTEXT_LABELS: Record<string, string> = {
  method: '인증 방법', status: '응답 상태', rememberMe: '이메일 기억 선택', authenticator: '인증 앱 사용',
  mfaMethods: '인정할 2차 인증 방식',
  factorChanged: '인증 방법 변경', clientId: '앱 ID', applicationSlug: '앱 주소 이름', scope: '권한 범위', scopes: '권한 범위',
  provider: '제공자', delivery: '발송 방법', reason: '처리 사유', attempts: '시도 횟수', count: '항목 수',
  sent: '발송 여부', enabled: '사용 여부', changes: '변경 사항', fields: '변경한 항목',
}
const WORDS: Record<string, string> = {
  ...METHODS, bad: '자동화가 감지됐어요', good: '허용된 자동화예요', notDetected: '감지되지 않았어요', low: '낮음', medium: '보통', high: '높음',
  missing: '요청에 브라우저 정보가 없어요.', automation: '자동화 도구로 표시된 브라우저예요.', unreadable: '브라우저나 운영체제를 읽을 수 없어요.',
  invalid_credentials: '로그인 정보가 맞지 않아요.', invalid_password: '비밀번호가 맞지 않아요.', invalid_code: '인증 코드가 맞지 않아요.',
  expired: '유효 시간이 지났어요.', location_denied: '이 위치에서는 로그인할 수 없어요.', code_not_enough: '이 계정은 코드만으로 로그인할 수 없어요.',
}

function contextText(key: string, value: unknown): string | null {
  if ((key === 'reason' || key === 'method') && typeof value === 'string') return WORDS[value] ?? null
  return textOf(value)
}

function Row({ label, children }: { label: string; children?: ReactNode }) {
  if (children == null || children === '') return null
  return <><dt className="text-ink-3">{label}</dt><dd className="min-w-0 wrap-anywhere text-ink">{children}</dd></>
}

function Group({ title, first, empty, children }: { title: string; first?: boolean; empty?: string | false; children: ReactNode }) {
  return (
    <section className={`min-w-0 space-y-3 ${first ? '' : 'border-t pt-4'}`}>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      {empty ? <p className="text-[13px] text-ink-3">{empty}</p> : <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px] sm:grid-cols-[7rem_minmax(0,1fr)]">{children}</dl>}
    </section>
  )
}

function PersonName({ id, person }: { id: string; person: Person }) {
  if (!person) return <span className="font-mono text-xs">{id}</span>
  return <Link to="/admin/users/$id" params={{ id }} className="block hover:underline">{person.name}<span className="block text-xs text-ink-3">{person.email}</span></Link>
}

function Copyable({ text, label }: { text: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className="min-w-0 font-mono text-xs">{text}</span>
      <Button variant="ghost" size="icon-xs" className="shrink-0" aria-label={label} onClick={() => void navigator.clipboard.writeText(text).then(() => toast.success('복사했어요.'), () => toast.error('복사하지 못했어요.'))}>
        <CopyIcon />
      </Button>
    </span>
  )
}

function Prior({ use }: { use: PriorUse }) {
  if (!use.count) return '이전 사용 기록이 없어요.'
  return <>{`이전 로그인에 ${use.count.toLocaleString('ko-KR')}회 기록됐어요.`}<span className="block text-xs text-ink-3">{use.firstSeenAt ? <>처음 {formatExact(use.firstSeenAt)}<br /></> : null}{use.lastSeenAt ? `최근 ${formatExact(use.lastSeenAt)}` : null}</span></>
}

function sentence(event: AuditEvent): string {
  switch (event.origin?.kind) {
    case 'person': return event.knownDevice && event.knownDevice.kind !== 'browser' ? `본인 계정의 로그인 세션에서 ${KNOWN_DEVICE_LABELS[event.knownDevice.kind]}로 요청했어요.` : '본인 계정의 로그인 세션에서 요청했어요.'
    case 'admin': return '관리자 권한으로 요청했어요.'
    case 'impersonation': return '관리자가 이 계정에 대리 접속한 세션에서 요청했어요.'
    case 'client': return '인증된 앱이나 서버에서 요청했어요.'
    case 'system': return 'WorkPass가 자동으로 처리했어요.'
    case 'anonymous': return '로그인으로 신원이 확인되기 전에 들어온 요청이에요.'
    default: return '어떤 방식으로 요청했는지 기록이 없어요.'
  }
}

function recordOf(raw: string | null): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(raw ?? '')
    return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
  } catch { return {} }
}

function textOf(value: unknown): string | null {
  if (typeof value === 'boolean') return value ? '예' : '아니요'
  if (typeof value === 'string') return WORDS[value] ?? value
  if (typeof value === 'number') return String(value)
  if (Array.isArray(value)) return value.map(textOf).filter(Boolean).join(', ') || null
  return null
}

/** The same facts can be shown in a sheet or inside a report dialog. */
export function AuditEventFacts({ event: summary, onTrace }: { event: AuditEvent; onTrace?: (code: string) => void }) {
  const detail = useQuery({
    queryKey: ['audit-event', summary.id],
    queryFn: () => apiFetch<{ event: AuditEvent }>(`/api/admin/audit-events/${encodeURIComponent(summary.id)}`),
  })
  const event = detail.data ? { ...summary, ...detail.data.event } : summary
  const { client, network, knownDevice, login, addressSnapshot, traceId } = event
  const context = recordOf(event.event_context)
  const raw = Object.keys(context).length ? JSON.stringify(context, null, 2) : event.event_context
  const failure = event.event_type === 'system.request.failed' ? requestFailureOf(event.event_context) : null
  const cause = failure?.cause ?? (event.outcome === 'failure' && typeof context.reason === 'string' ? WORDS[context.reason] : null)
  const place = network?.place ?? placeOf(event.client_geo)
  const saved = addressSnapshot?.data
  const savedPlace = [...new Set([saved?.city, saved?.region, countryName(saved?.countryCode)].filter(Boolean))].join(', ')
  const signals = Object.entries(SIGNALS).filter(([key]) => event.signals?.[key] != null)
  const extra = Object.entries(CONTEXT_LABELS).filter(([key]) => !cause || key !== 'reason').flatMap(([key, label]) => {
    const value = contextText(key, context[key])
    return value === null ? [] : [{ key, label, value }]
  })
  const deviceRecorded = Boolean(knownDevice || client?.browser || client?.os || client?.userAgent || event.history?.device || signals.length)
  const networkRecorded = Boolean(place || event.client_ip || network?.asn || network?.organisation || saved || event.history?.address)
  const originRecorded = event.origin && event.origin.kind !== 'unknown'
  return (
    <div className="min-w-0 space-y-5">
      <p className="text-sm leading-relaxed font-medium wrap-anywhere text-ink">{auditSummary(event, place ? namedPlace(place) : null)}</p>
      {detail.isPending ? <p role="status" className="text-xs text-ink-3">상세 기록을 불러오고 있어요.</p> : null}
      {detail.isError ? <p role="status" className="text-xs text-ink-2">상세 기록을 불러오지 못했어요. <Button size="xs" variant="ghost" onClick={() => void detail.refetch()}>다시 불러오기</Button></p> : null}
      <Group title="무슨 일" first>
        <Row label="시각">{formatExact(event.occurred_at)}</Row>
        <Row label="결과">{RESULT[event.outcome]}</Row>
        {event.outcome === 'failure' ? <Row label="원인">{cause ?? EMPTY}</Row> : null}
        {failure?.status ? <Row label="응답 상태">{failure.status}</Row> : null}
        {failure?.cfRay ? <Row label="Cloudflare 추적"><Copyable text={failure.cfRay} label="Cloudflare 추적 ID 복사" /></Row> : null}
        <Row label="추적 코드">{traceId ? <div className="flex flex-col items-start gap-1"><Copyable text={traceId} label="추적 코드 복사" />{onTrace ? <Button variant="outline" size="xs" className="h-auto whitespace-normal py-1 text-left" onClick={() => onTrace(traceId)}>같은 요청의 기록 모두 보기</Button> : null}</div> : null}</Row>
        {event.resource ? <Row label={RESOURCE_KIND_LABELS[event.resource.kind]}>{resourceText(event.resource)}</Row> : null}
        {event.target_user_id && event.target_user_id !== event.actor_user_id ? <Row label="대상"><PersonName id={event.target_user_id} person={event.target} /></Row> : null}
      </Group>
      <Group title="누가" empty={!originRecorded && !event.actor_user_id && '이 기록에는 요청한 쪽이 남아 있지 않아요.'}>
        {originRecorded ? <Row label="요청한 쪽"><AuditEventOrigin event={event} /><span className="block text-ink-2">{sentence(event)}</span></Row> : null}
        {event.actor_user_id ? <Row label="계정"><PersonName id={event.actor_user_id} person={event.actor} /></Row> : null}
      </Group>
      <Group title="기기와 브라우저" empty={!deviceRecorded && '이 기록에는 기기나 브라우저 정보가 남아 있지 않아요.'}>
        {knownDevice && knownDevice.kind !== 'browser' ? <Row label={KNOWN_DEVICE_LABELS[knownDevice.kind]}>{knownDevice.name}</Row> : null}
        {client ? <>
          <Row label="기기">{client.model}</Row>
          <Row label="기기 종류">{client.kind ? KINDS[client.kind] : null}</Row>
          <Row label="브라우저">{[client.browser, client.browserVersion].filter(Boolean).join(' ')}</Row>
          <Row label="운영체제">{[client.os, client.osVersion].filter(Boolean).join(' ')}</Row>
          <Row label="앱 내 브라우저">{textOf(client.inApp)}</Row>
          <Row label="브라우저 식별문">{client.userAgent ? <span className="text-xs text-ink-2">{client.userAgent}</span> : null}</Row>
        </> : null}
        {event.history?.device ? <Row label="이전 기기 사용"><Prior use={event.history.device} /></Row> : null}
        {signals.length ? <Row label="기기 검사">{event.signalBasis === 'request' ? '이 요청에서 확인했어요.' : '관련 로그인에서 확인했어요.'}</Row> : null}
        {signals.map(([key, label]) => <Row key={key} label={label}>{textOf(event.signals?.[key])}</Row>)}
      </Group>
      <Group title="접속한 곳" empty={!networkRecorded && '이 기록에는 접속한 곳이 남아 있지 않아요.'}>
        <Row label="IP 주소">{event.client_ip ? <IpAddress ip={event.client_ip} /> : null}</Row>
        <Row label="위치">{place ? <Flagged code={network?.country ?? event.client_geo?.country}>{namedPlace(place)}</Flagged> : null}</Row>
        <Row label="네트워크">{event.client_ip && network?.company != null ? network.company ? '회사 네트워크' : '외부' : null}</Row>
        <Row label="네트워크 제공자">{[network?.organisation, network?.asn ? `AS${network.asn.replace(/^AS/i, '')}` : null].filter(Boolean).join(' · ') || null}</Row>
        {event.history?.address ? <Row label="이전 주소 사용"><Prior use={event.history.address} /></Row> : null}
        <Row label="당시 주소 기록">{addressSnapshot?.knownAt ? `${formatExact(addressSnapshot.knownAt)}에 확인했어요.` : null}</Row>
        {saved ? <>
          <Row label="당시 회선">{[saved.provider ?? saved.asOrganization, typeLabel(saved.type), saved.asn ? `AS${saved.asn}` : null].filter(Boolean).join(' · ') || null}</Row>
          <Row label="당시 위치">{savedPlace ? <Flagged code={saved.countryCode}>{savedPlace}</Flagged> : null}</Row>
          {saved.trustScore != null ? <Row label="주소 신뢰 점수">{saved.trustScore}</Row> : null}
          {saved.flags ? Object.entries(SNAPSHOT_FLAGS).map(([key, label]) => {
            const flag = saved.flags?.[key as keyof typeof SNAPSHOT_FLAGS]
            return flag == null ? null : <Row key={key} label={label}>{textOf(flag)}</Row>
          }) : null}
        </> : null}
      </Group>
      <Group title="관련 로그인" empty={!login && '이 요청과 연결된 로그인 기록이 없어요.'}>
        {login ? <><Row label="시각">{formatExact(login.at)}</Row><Row label="방법">{login.method ? METHODS[login.method] : null}</Row></> : null}
        {login?.ip && login.ip !== event.client_ip ? <Row label="로그인 IP"><IpAddress ip={login.ip} /></Row> : null}
      </Group>
      <Group title="추가 정보">
        {extra.map(({ key, label, value }) => <Row key={key} label={label}>{value}</Row>)}
        <Row label="요청 경로"><span className="font-mono text-xs">{event.request_path}</span></Row>
        <Row label="이벤트 ID"><Copyable text={event.id} label="이벤트 ID 복사" /></Row>
      </Group>
      <details className="min-w-0 border-t pt-4">
        <DisclosureSummary className="text-sm font-medium">원본 기록 보기</DisclosureSummary>
        {raw ? <pre className="mt-3 max-h-80 overflow-auto bg-tint p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">{raw}</pre> : <p className="mt-3 text-xs text-ink-3">{EMPTY}</p>}
      </details>
    </div>
  )
}

export function AuditDetail({ event, onClose, onTrace }: { event: AuditEvent | null; onClose: () => void; onTrace: (code: string) => void }) {
  return (
    <Sheet open={event !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full gap-0 shadow-none sm:max-w-lg sm:border-l">
        {event ? <>
          <SheetHeader className="shrink-0 border-b pb-4">
            <SheetTitle className="wrap-anywhere">{auditHeading(event.event_type)}</SheetTitle>
            <SheetDescription className="sr-only">감사 로그에 남은 요청의 상세 기록이에요.</SheetDescription>
          </SheetHeader>
          <div className="min-h-0 min-w-0 overflow-y-auto px-5 py-5"><AuditEventFacts event={event} onTrace={onTrace} /></div>
        </> : null}
      </SheetContent>
    </Sheet>
  )
}
