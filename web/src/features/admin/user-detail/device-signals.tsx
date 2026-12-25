import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { Flagged } from '@/components/country-flag'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { countryName } from '@/features/security/sessions'
import { Fact, Facts, Failed, Loading, Nothing } from './shared'

/** GET /api/admin/users/:id/sign-ins/:loginId/device-signals (src/security/device-check-routes.ts). */
type Flag = boolean | null
type Level = 'low' | 'medium' | 'high' | null
type Counts = { m5: number | null; h1: number | null; h24: number | null }
export type DeviceSignalsAnswer = {
  signIn: { id: string; at: string }
  plan?: 'free' | 'paid'
  check: null | {
    source: 'fingerprint' | 'open_source'
    action: string
    checkedAt: string
    verdict: 'allow' | 'step_up' | 'deny' | 'observe' | null
    reasons: string[]
    completed: boolean
    confidence: number | null
    visitorFound: Flag
    firstSeenAt: string | null
    lastSeenAt: string | null
    vpn: { detected: Flag; confidence: Level; originTimezone: string | null; originCountry: string | null; originCountryConfidence: Level; methods: Record<string, boolean> | null }
    proxy: { detected: Flag; confidence: Level; type: string | null; provider: string | null }
    tampering: { detected: Flag; confidence: Level; anomalyScore: number | null; antiDetectBrowser: Flag }
    developerTools: Flag
    suspectScore: number | null
    highActivity: Flag
    blocklist: { torNode: Flag; attackSource: Flag; emailSpam: Flag }
    datacenter: Flag
    asn: string | null
    asnName: string | null
    bot: 'bad' | 'good' | 'not_detected' | null
    incognito: Flag
    virtualMachine: Flag
    rareDevice: Flag
    privacySettings: Flag
    velocity: Record<string, Counts> | null
    place: { countryCode: string | null; countryName: string | null; region: string | null; city: string | null; timezone: string | null; latitude: number | null; longitude: number | null; accuracyKm: number | null }
    browser: { name: string | null; version: string | null; os: string | null; osVersion: string | null; device: string | null }
  }
  device: null | {
    firstSeenAt: string | null
    checks: number
    signIns: number
    lastDay: number
    lastWeek: number
    sameNetworkLastDay: number | null
    otherAccounts: Array<{ id: string; name: string | null; email: string | null; lastAt: string }>
    otherAccountsHidden: number
  }
}

const VERDICT: Record<string, string> = {
  allow: '통과했어요',
  step_up: '추가 인증이 필요하다고 봤어요',
  deny: '막았어요',
  observe: '기록만 하고 막지 않았어요',
}

const ACTION: Record<string, string> = {
  'login.password': '비밀번호 로그인',
  'login.passkey': '패스키 로그인',
  'login.code': '코드 로그인',
  'app.opening': '앱 열기',
}

/** Why, in the words of the sign-in history. An unknown one is named as such, never shown raw. */
const REASON: Record<string, string> = {
  untrusted_device: '이 계정이 아직 신뢰하지 않은 기기예요',
  low_identification_confidence: '전에 본 기기인지 확실하지 않았어요',
  vpn_detected: 'VPN을 거쳐 접속했어요',
  proxy_detected: '프록시를 거쳐 접속했어요',
  tampering_detected: '브라우저가 변조된 흔적이 있었어요',
  bot_detected: '자동화 프로그램으로 보였어요',
  tor_network_detected: 'Tor 네트워크에서 접속했어요',
  ip_blocklisted: '공격이나 스팸에 쓰인 주소에서 접속했어요',
  datacenter_ip_detected: '데이터센터 주소에서 접속했어요',
  virtual_machine_detected: '가상 머신에서 접속했어요',
  developer_tools_detected: '개발자 도구가 열려 있었어요 (참고만 해요)',
  incognito_detected: '시크릿 창이었어요 (참고만 해요)',
  privacy_settings_detected: '추적을 막는 브라우저 설정이 있었어요',
  rare_device_detected: '아주 드문 기기 구성이었어요',
  high_activity_device_detected: '최근 하루 동안 이 기기의 활동이 많았어요',
  simulator_detected: '시뮬레이터에서 접속했어요',
  suspect_score_threshold: '의심 점수가 정해 둔 값을 넘었어요',
  impossible_travel: '직전 로그인과 너무 먼 곳에서 짧은 사이에 접속했어요',
  history_distance_exceeded: '평소 로그인한 곳에서 멀리 떨어져 있었어요',
  geo_position_unavailable: '접속한 위치를 알 수 없었어요',
  rapid_network_change: '짧은 사이에 네트워크가 바뀌었어요',
  rapid_device_change: '짧은 사이에 기기가 바뀌었어요',
  rapid_device_and_country_change: '짧은 사이에 기기와 나라가 함께 바뀌었어요',
  observation_unavailable: '확인 결과를 저장하지 못했어요',
}

const LEVEL: Record<string, string> = { low: '낮음', medium: '보통', high: '높음' }

/** The Smart Signals the Free plan leaves out (src/security/fingerprint.ts SIGNALS_NOT_ON_FREE_PLAN). */
type Absent = 'plan' | 'missing'

function absentText(why: Absent) {
  return why === 'plan' ? '무료 요금제에서 제공하지 않아요' : '받지 못했어요'
}

function YesNo({ value, absent = 'missing', yes = '예' }: { value: Flag; absent?: Absent; yes?: string }) {
  if (value === null) return <span className="text-ink-3">{absentText(absent)}</span>
  return value ? <span className="font-medium text-ink">{yes}</span> : <span>아니요</span>
}

function Text({ children }: { children: ReactNode }) {
  return children === null || children === undefined || children === '' ? <span className="text-ink-3">받지 못했어요</span> : <>{children}</>
}

/** The parts that are there, each once. */
const joined = (...parts: Array<string | null | undefined | false>) => [...new Set(parts.filter(Boolean))].join(' · ')

/** Fingerprint gives the number alone, Cloudflare's is stored with its prefix. */
const asNumber = (asn: string | null) => (asn && /^\d+$/.test(asn) ? `AS${asn}` : asn)

/** How sure Fingerprint was that this is the browser it saw before, in words. */
function certainty(score: number | null): string | null {
  if (score === null) return null
  const percent = `${Math.round(score * 100)}%`
  if (score >= 0.95) return `아주 확실해요 (${percent})`
  if (score >= 0.7) return `꽤 확실해요 (${percent})`
  if (score >= 0.5) return `조금 애매해요 (${percent})`
  return `많이 애매해요 (${percent})`
}

const VELOCITY: Array<[string, string]> = [
  ['events', '이 기기의 확인'],
  ['ip_events', '같은 주소에서 한 확인'],
  ['distinct_ip', '이 기기가 쓴 주소'],
  ['distinct_country', '이 기기가 접속한 나라'],
  ['distinct_linked_id', '이 기기로 쓴 계정'],
  ['distinct_visitor_id_by_linked_id', '이 계정이 쓴 기기'],
  ['distinct_ip_by_linked_id', '이 계정이 쓴 주소'],
]

const VPN_METHOD: Record<string, string> = {
  timezone_mismatch: '시간대가 주소와 달라요',
  public_vpn: '공개 VPN의 주소예요',
  relay: '중계 서비스(예: iCloud 비공개 릴레이)예요',
  os_mismatch: '운영체제가 네트워크와 달라요',
  ml_prediction: '학습 모델이 VPN으로 봤어요',
  auxiliary_mobile: '모바일 추가 확인',
}

const counts = (value: Counts | undefined) =>
  value ? joined(value.m5 !== null && `5분 ${value.m5}`, value.h1 !== null && `1시간 ${value.h1}`, value.h24 !== null && `24시간 ${value.h24}`) || null : null

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-1.5">
      <h3 className="px-2 text-[13px] font-medium text-ink">{title}</h3>
      <Facts>{children}</Facts>
    </section>
  )
}

/**
 * Everything our own record kept of the device of one sign-in: what decided the verdict, how sure the
 * identification was, this device's history here, and each signal as yes, no, or not provided. Fingerprint keeps
 * a Free plan's events for seven days; this is from our own record, kept 180 days. Rendered inside the view of one
 * sign-in of user detail; `userId` defaults to the user of the page.
 */
export function DeviceSignals({ loginId, userId }: { loginId: string; userId?: string }) {
  const params = useParams({ strict: false }) as { id?: string }
  const id = userId ?? params.id ?? ''
  const query = useQuery({
    queryKey: ['admin', 'users', 'detail', id, 'sign-ins', loginId, 'device-signals'],
    queryFn: () => apiFetch<DeviceSignalsAnswer>(`/api/admin/users/${encodeURIComponent(id)}/sign-ins/${encodeURIComponent(loginId)}/device-signals`),
    enabled: Boolean(id && loginId),
  })
  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="기기 확인 기록" />
  const { check, device, plan } = query.data
  if (!check) return <Nothing>이 로그인에는 기기 확인 기록이 없어요. 기기 확인이 꺼져 있었거나, 기록을 남기기 전의 로그인이에요.</Nothing>

  const open = check.source === 'open_source'
  // Missing signals: left out by the Free plan, or simply not received.
  const excluded: Absent = plan === 'free' && !open ? 'plan' : 'missing'
  const reasons = check.reasons.filter((reason) => reason !== '')
  const place = check.place
  const browser = check.browser
  return (
    <div className="flex min-w-0 flex-col gap-5 text-[13px]">
      <Group title="판정">
        <Fact label="결과">
          <span className="font-medium">{VERDICT[check.verdict ?? ''] ?? '판정을 기록하지 못했어요'}</span>
          <span className="block text-ink-2">{joined(ACTION[check.action] ?? '기기 확인', formatDateTime(check.checkedAt))}</span>
        </Fact>
        <Fact label="이유">
          {reasons.length === 0 ? (
            '눈에 띄는 신호가 없었어요'
          ) : (
            <ul className="flex flex-col gap-0.5">
              {reasons.map((reason) => (
                <li key={reason}>{REASON[reason] ?? '이 화면이 아직 모르는 이유예요'}</li>
              ))}
            </ul>
          )}
        </Fact>
        <Fact label="확인 방법">
          {open ? (
            <>
              무료 공개 버전(FingerprintJS)이에요. 이번 달 Fingerprint 한도를 다 썼을 때 써요.
              <span className="block text-ink-2">기기 값은 브라우저가 알려준 값이라 꾸며낼 수 있어요. 그래서 신뢰한 기기로 삼지 않고, 처음 보는 기기인지만 가려요.</span>
            </>
          ) : (
            'Fingerprint가 서버에서 확인한 결과예요'
          )}
        </Fact>
        {open ? null : <Fact label="기기를 알아본 정도"><Text>{certainty(check.confidence)}</Text></Fact>}
      </Group>

      <Group title="이 기기의 기록">
        <Fact label="처음 본 때">
          <Text>
            {joined(
              device?.firstSeenAt && `여기서 ${formatDateTime(device.firstSeenAt)}`,
              !open && check.firstSeenAt && `Fingerprint에서 ${formatDateTime(check.firstSeenAt)}`,
            )}
          </Text>
        </Fact>
        {open ? null : (
          <Fact label="전에 본 기기">
            <YesNo value={check.visitorFound} yes="예, Fingerprint가 전에 본 기기예요" />
          </Fact>
        )}
        <Fact label="이 기기로 한 로그인">
          {device ? `${device.signIns}번` : <Text>{null}</Text>}
          {device ? <span className="block text-ink-2">지난 24시간 {device.lastDay}번 · 지난 7일 {device.lastWeek}번 확인</span> : null}
        </Fact>
        {device?.sameNetworkLastDay !== null && device?.sameNetworkLastDay !== undefined ? (
          <Fact label="같은 네트워크에서">지난 24시간 {device.sameNetworkLastDay}번 확인</Fact>
        ) : null}
        <Fact label="같은 기기의 다른 계정">
          {!device || (device.otherAccounts.length === 0 && device.otherAccountsHidden === 0) ? (
            '없어요'
          ) : (
            <ul className="flex flex-col gap-0.5">
              {device.otherAccounts.map((other) => (
                <li key={other.id}>
                  <Link to="/admin/users/$id" params={{ id: other.id }} className="inline-flex min-h-10 items-center underline-offset-4 hover:underline sm:min-h-0">
                    {other.name || other.email || '이름 없는 계정'}
                  </Link>
                  <span className="ml-2 text-ink-3 tabular-nums">{formatDateTime(other.lastAt)}</span>
                </li>
              ))}
              {device.otherAccountsHidden > 0 ? <li className="text-ink-2">볼 수 없는 계정 {device.otherAccountsHidden}개</li> : null}
            </ul>
          )}
          {open && device && device.otherAccounts.length > 0 ? <span className="block text-ink-2">브라우저가 알려준 값으로 찾았어요.</span> : null}
        </Fact>
      </Group>

      <Group title="신호">
        <Fact label="VPN">
          <YesNo value={check.vpn.detected} />
          {check.vpn.detected !== null ? (
            <span className="block text-ink-2">
              {joined(
                check.vpn.confidence && `확실한 정도 ${LEVEL[check.vpn.confidence]}`,
                check.vpn.methods && Object.entries(check.vpn.methods).filter(([, on]) => on).map(([name]) => VPN_METHOD[name] ?? '다른 방법').join(', '),
                check.vpn.originTimezone && `기기 시간대 ${check.vpn.originTimezone}`,
                check.vpn.originCountry && check.vpn.originCountry !== 'unknown' && `실제 나라 ${countryName(check.vpn.originCountry)}${check.vpn.originCountryConfidence ? ` (확실한 정도 ${LEVEL[check.vpn.originCountryConfidence]})` : ''}`,
              )}
            </span>
          ) : null}
        </Fact>
        <Fact label="프록시">
          <YesNo value={check.proxy.detected} />
          {check.proxy.detected ? (
            <span className="block text-ink-2">
              {joined(
                check.proxy.type === 'residential' ? '가정용 회선' : check.proxy.type === 'data_center' ? '데이터센터' : check.proxy.type && '종류 모름',
                check.proxy.provider,
                check.proxy.confidence && `확실한 정도 ${LEVEL[check.proxy.confidence]}`,
              )}
            </span>
          ) : null}
        </Fact>
        <Fact label="브라우저 변조">
          <YesNo value={check.tampering.detected} />
          {check.tampering.detected !== null ? (
            <span className="block text-ink-2">
              {joined(
                check.tampering.confidence && `확실한 정도 ${LEVEL[check.tampering.confidence]}`,
                check.tampering.anomalyScore !== null && `드문 정도 ${Math.round(check.tampering.anomalyScore * 100)}%`,
                check.tampering.antiDetectBrowser === true && '탐지를 피하는 브라우저',
              )}
            </span>
          ) : null}
        </Fact>
        <Fact label="개발자 도구"><YesNo value={check.developerTools} /></Fact>
        <Fact label="의심 점수">
          <Text>{check.suspectScore === null ? null : `${check.suspectScore}점 (0점이 가장 안전해요)`}</Text>
        </Fact>
        <Fact label="활동이 많은 기기"><YesNo value={check.highActivity} /></Fact>
        <Fact label="Tor 네트워크"><YesNo value={check.blocklist.torNode} /></Fact>
        <Fact label="공격에 쓰인 주소"><YesNo value={check.blocklist.attackSource} /></Fact>
        <Fact label="스팸에 쓰인 주소"><YesNo value={check.blocklist.emailSpam} /></Fact>
        <Fact label="데이터센터 주소"><YesNo value={check.datacenter} /></Fact>
        <Fact label="자동화 프로그램">
          {check.bot === null ? <span className="text-ink-3">{absentText(excluded)}</span> : check.bot === 'bad' ? <span className="font-medium">예</span> : check.bot === 'good' ? '예, 검색 엔진 같은 알려진 프로그램' : '아니요'}
        </Fact>
        <Fact label="시크릿 창"><YesNo value={check.incognito} absent={excluded} /></Fact>
        <Fact label="가상 머신"><YesNo value={check.virtualMachine} absent={excluded} /></Fact>
        <Fact label="드문 기기"><YesNo value={check.rareDevice} absent={excluded} /></Fact>
        <Fact label="추적을 막는 브라우저"><YesNo value={check.privacySettings} absent={excluded} /></Fact>
      </Group>

      {open ? null : (
        <Group title="짧은 사이 반복된 사용">
          {VELOCITY.map(([key, label]) => (
            <Fact key={key} label={label}>
              <Text>{counts(check.velocity?.[key])}</Text>
            </Fact>
          ))}
        </Group>
      )}

      <Group title={open ? '위치와 네트워크 (Cloudflare가 본 값)' : '위치와 브라우저'}>
        <Fact label="나라">
          {place.countryCode ? <Flagged code={place.countryCode}>{countryName(place.countryCode) || place.countryName}</Flagged> : <Text>{null}</Text>}
        </Fact>
        <Fact label="지역과 도시"><Text>{joined(place.region, place.city) || null}</Text></Fact>
        <Fact label="시간대"><Text>{place.timezone}</Text></Fact>
        <Fact label="좌표">
          <Text>
            {place.latitude === null || place.longitude === null
              ? null
              : `${place.latitude.toFixed(2)}, ${place.longitude.toFixed(2)}${place.accuracyKm !== null ? ` (반경 ${place.accuracyKm}km 안)` : ''}`}
          </Text>
        </Fact>
        <Fact label="네트워크"><Text>{joined(asNumber(check.asn), check.asnName) || null}</Text></Fact>
        {open ? null : (
          <>
            <Fact label="브라우저"><Text>{joined(browser.name, browser.version) || null}</Text></Fact>
            <Fact label="운영체제"><Text>{joined(browser.os, browser.osVersion) || null}</Text></Fact>
            <Fact label="기기"><Text>{browser.device}</Text></Fact>
          </>
        )}
      </Group>
      <p className="px-2 text-xs text-pretty text-ink-3">
        우리 서버에 180일 동안 남긴 기록이에요. Fingerprint는 무료 요금제에서 7일만 보관해요. IP 주소는 로그인 기록에만 있어요.
      </p>
    </div>
  )
}
