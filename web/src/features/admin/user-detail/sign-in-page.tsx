import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from '@tanstack/react-router'
import type { ComponentType } from 'react'
import { cn } from 'cn'
import { BackLink } from '@/components/back-link'
import { Flagged } from '@/components/country-flag'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { TOUCH } from '@/features/portal/touch'
import { IpAddress } from '@/features/network/ip-address'
import { ScoreRing, State } from '@/features/network/address-cards'
import { ageText, countryName, trustBand, trustTone, typeLabel } from '@/features/network/labels'
import type { AddressSnapshot } from '@/features/network/types'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import type { PersonDetail } from '../people-data'
import { Fact, Facts, Section, useUserData } from './shared'

/**
 * The device check of one sign-in, when it exists (agent-owned file, `DeviceSignals`). Looked for at build
 * time, so this page shows it as soon as the file is there and builds without it.
 */
const signalModules = import.meta.glob<{ DeviceSignals?: ComponentType<{ loginId: string; userId?: string }> }>('./device-signals.tsx', { eager: true })
const DeviceSignals = Object.values(signalModules)[0]?.DeviceSignals ?? null

type Edge = {
  colo: string | null
  country: string | null
  region: string | null
  city: string | null
  timezone: string | null
  asn: number | null
  asOrganization: string | null
  tlsVersion: string | null
  httpProtocol: string | null
  clientTcpRtt: number | null
}

type SignIn = {
  signIn: { id: string; at: string; method: string | null; device: string; location: string | null; ip: string | null; asn: number | null; organization: string | null; reported: boolean }
  edge: Edge | null
  snapshot: { data: AddressSnapshot | null; knownAt: string | null } | null
  address: string | null
}

const METHODS: Record<string, string> = { password: '비밀번호', passkey: '패스키', email: '이메일 코드', sms: '문자 코드' }
const PAGE = cn('mx-auto flex w-full max-w-4xl flex-col gap-7 pt-6', TOUCH)
const none = <span className="text-ink-3">기록 없음</span>

/** One sign-in of a person (/admin/users/:id/sign-ins/:loginId). */
export function SignInPage() {
  const { id, loginId } = useParams({ strict: false }) as { id: string; loginId: string }
  const person = useUserData<PersonDetail>(id, 'detail')
  const query = useQuery({
    queryKey: ['admin', 'users', 'detail', id, 'sign-in', loginId],
    queryFn: () => apiFetch<SignIn>(`/api/admin/users/${encodeURIComponent(id)}/sign-ins/${encodeURIComponent(loginId)}`),
    retry: false,
  })
  const back = (
    <BackLink to={`/admin/users/${id}`} search={{ tab: 'devices' }}>
      {person.data?.user.name ?? '사용자'}
    </BackLink>
  )
  if (query.isPending) {
    return (
      <div className={PAGE}>
        {back}
        <Skeleton className="h-8 w-64 rounded-md" />
        <Skeleton className="h-40 w-full rounded-md" />
      </div>
    )
  }
  if (query.error) {
    return (
      <div className={PAGE}>
        {back}
        <Alert variant="destructive"><AlertDescription>로그인 기록을 찾을 수 없거나 불러오지 못했어요.</AlertDescription></Alert>
      </div>
    )
  }
  const { signIn, edge, snapshot } = query.data
  const known = snapshot?.data ?? null
  return (
    <div className={PAGE}>
      <div className="flex flex-col gap-2">
        {back}
        <h1 className="text-2xl leading-tight font-semibold tracking-[-0.02em] text-ink">{formatWhen(signIn.at)} 로그인</h1>
        <p className="text-[13px] text-ink-2">
          {[person.data?.user.name, signIn.device, METHODS[signIn.method ?? ''] ?? null].filter(Boolean).join(' · ')}
        </p>
      </div>

      <Section title="로그인">
        <Facts>
          <Fact label="시각">{formatDateTime(signIn.at)}</Fact>
          <Fact label="결과">
            <span className="flex flex-wrap items-center gap-2">
              로그인 성공
              {signIn.reported ? <Badge variant="destructive">사용자가 모르는 로그인이라고 신고함</Badge> : null}
            </span>
          </Fact>
          <Fact label="방식">{METHODS[signIn.method ?? ''] ?? signIn.method ?? none}</Fact>
          <Fact label="기기">{signIn.device}</Fact>
          <Fact label="IP 주소">
            <span className="flex flex-col gap-0.5">
              <IpAddress ip={signIn.ip} className="w-fit" />
              {query.data.address ? (
                <Link to="/admin/network/$ip" params={{ ip: query.data.address }} className="w-fit text-[13px] text-ink-2 underline underline-offset-4 hover:text-ink max-md:py-2.5">
                  이 주소 자세히 보기
                </Link>
              ) : null}
            </span>
          </Fact>
        </Facts>
      </Section>

      <Section title="우리 Cloudflare 연결 정보" about="로그인 요청이 Cloudflare에 들어올 때 받은 정보예요. 외부 서비스에서 온 것이 아니에요.">
        {edge ? (
          <Facts>
            <Fact label="받은 데이터센터">{edge.colo ?? none}</Fact>
            <Fact label="위치">
              {[edge.city, edge.region, countryName(edge.country)].filter(Boolean).length
                ? <Flagged code={edge.country}>{[edge.city, edge.region, countryName(edge.country)].filter(Boolean).join(', ')}</Flagged>
                : signIn.location ?? none}
            </Fact>
            <Fact label="시간대">{edge.timezone ?? none}</Fact>
            <Fact label="네트워크">{edge.asn ? `AS${edge.asn}${edge.asOrganization ? ` · ${edge.asOrganization}` : ''}` : none}</Fact>
            <Fact label="암호화">{edge.tlsVersion ?? none}</Fact>
            <Fact label="HTTP 버전">{edge.httpProtocol ?? none}</Fact>
            <Fact label="왕복 시간">{edge.clientTcpRtt !== null ? `${edge.clientTcpRtt}ms` : none}</Fact>
          </Facts>
        ) : (
          <Facts>
            <Fact label="위치">{signIn.location ?? none}</Fact>
            <Fact label="네트워크">{signIn.asn ? `AS${signIn.asn}${signIn.organization ? ` · ${signIn.organization}` : ''}` : none}</Fact>
          </Facts>
        )}
      </Section>

      <Section
        title="그때 알던 IP 주소 정보"
        about={known && snapshot?.knownAt ? `${formatDateTime(snapshot.knownAt)}에 확인한 내용이에요 (${ageText(snapshot.knownAt)}). 주소는 주인이 바뀔 수 있어서 그때의 내용을 남겨 둬요.` : undefined}
      >
        {known ? (
          <Facts>
            <Fact label="회선 종류">{typeLabel(known.type) ?? none}</Fact>
            <Fact label="통신사·회사">{known.provider ?? none}{known.asn ? <span className="text-ink-2"> · AS{known.asn}</span> : null}</Fact>
            <Fact label="위치">{[known.city, known.region, countryName(known.countryCode)].filter(Boolean).join(', ') || none}</Fact>
            <Fact label="위험 탐지">
              <span className="flex flex-wrap gap-1.5">
                {([['VPN', known.flags.vpn], ['프록시', known.flags.proxy], ['Tor', known.flags.tor], ['악용 신고', known.flags.abuser]] as const).map(([name, found]) => (
                  <State key={name} tone={found === null ? 'plain' : found ? 'danger' : 'ok'}>{name} {found === null ? '확인 못 함' : found ? '있음' : '없음'}</State>
                ))}
              </span>
            </Fact>
            {known.trustScore !== null ? (
              <Fact label="신뢰 점수">
                <span className="flex items-center gap-2.5"><ScoreRing score={known.trustScore} className="size-12 text-xs" /><State tone={trustTone(known.trustScore)}>{trustBand(known.trustScore)}</State></span>
              </Fact>
            ) : null}
          </Facts>
        ) : (
          <p className="border-y px-2 py-2.5 text-[13px] text-ink-2">
            {query.data.address ? '이 로그인 때 받은 주소 정보가 없어요. 조회가 꺼져 있었거나 ip.net.coffee가 답하지 않았어요.' : '내부 주소라 조회하지 않았어요.'}
          </p>
        )}
      </Section>

      {DeviceSignals ? (
        <Section title="기기 확인" about="로그인할 때 기록한 기기 판정과 신호예요.">
          <DeviceSignals loginId={signIn.id} userId={id} />
        </Section>
      ) : null}
    </div>
  )
}
