import type { ReactNode } from 'react'
import { cn } from 'cn'
import { Flagged } from '@/components/country-flag'
import { Badge } from '@/components/ui/badge'
import { formatDay } from '@/lib/format'
import {
  abuserLevel, companyType, countryName, rpkiText, snapshotOfLookup, trustBand, trustTone, typeLabel, verdictText, verdictTone, type Tone,
} from './labels'
import type { Blocklists, Lookup, Radar } from './types'

const count = (value: number) => value.toLocaleString('ko-KR')
const BADGE = { ok: 'success', warn: 'warning', danger: 'destructive', plain: 'secondary' } as const
const STROKE: Record<Tone, string> = { ok: 'stroke-ok', warn: 'stroke-warn', danger: 'stroke-danger', plain: 'stroke-ink-3' }
const TEXT: Record<Tone, string> = { ok: 'text-ok-text', warn: 'text-warn-text', danger: 'text-danger-text', plain: 'text-ink-2' }
const TICKS = 20

export const State = ({ tone, children }: { tone: Tone; children: ReactNode }) => (
  <Badge variant={BADGE[tone]} className="h-auto min-h-6 max-w-full rounded-full px-2.5 py-0.5 text-right whitespace-normal">{children}</Badge>
)

/** A score out of 100 as a ring of ticks, coloured by its band. */
export function ScoreRing({ score, className }: { score: number; className?: string }) {
  const lit = Math.round((score / 100) * TICKS)
  return (
    <span className={cn('relative inline-flex size-20 shrink-0 items-center justify-center', className)} role="img" aria-label={`100점 중 ${score}점`}>
      <svg viewBox="0 0 40 40" className="absolute inset-0 size-full -rotate-90" aria-hidden="true">
        {Array.from({ length: TICKS }, (_, index) => (
          <circle
            key={index} cx="20" cy="20" r="17.5" fill="none" strokeWidth="4" pathLength={100}
            strokeDasharray="3.7 96.3" strokeDashoffset={-index * (100 / TICKS)}
            className={index < lit ? STROKE[trustTone(score)] : 'stroke-surface-3'}
          />
        ))}
      </svg>
      <span className="text-[1.35em] font-semibold text-ink tabular-nums">{score}</span>
    </span>
  )
}

function Card({ title, className, children }: { title: string; className?: string; children: ReactNode }) {
  return (
    <section className={cn('flex min-w-0 flex-col gap-1.5 rounded-xl border bg-card p-4', className)}>
      <h2 className="text-[13px] font-semibold text-ink">{title}</h2>
      {children}
    </section>
  )
}

const Rows = ({ children }: { children: ReactNode }) => <dl className="flex flex-col divide-y divide-dashed text-[13px]">{children}</dl>

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-h-10 items-center justify-between gap-4 py-1.5">
      <dt className="shrink-0 text-ink-2">{label}</dt>
      <dd className="min-w-0 text-right wrap-anywhere text-ink">{children}</dd>
    </div>
  )
}

const unknown = <span className="text-ink-3">알 수 없음</span>

/** Found is bad (`tone`), not found is good, and no answer is neither. */
function Found({ value, tone = 'danger' }: { value: boolean | null; tone?: Tone }) {
  if (value === null) return <State tone="plain">확인 못 함</State>
  return <State tone={value ? tone : 'ok'}>{value ? '감지됨' : '감지되지 않음'}</State>
}

function Score({ lookup }: { lookup: Lookup }) {
  const { trustScore: score, aiVerdict } = lookup
  const verdict = verdictText(aiVerdict?.label)
  if (score === null && !verdict) return null
  return (
    <Card title="신뢰 점수">
      <div className="flex flex-1 items-center gap-4 py-1">
        {score !== null ? <ScoreRing score={score} /> : null}
        <div className="flex min-w-0 flex-col items-start gap-1.5">
          {score !== null ? <p className={cn('text-lg leading-tight font-semibold', TEXT[trustTone(score)])}>{trustBand(score)}</p> : null}
          {verdict ? <State tone={verdictTone(aiVerdict?.label)}>{verdict}</State> : null}
          {verdict && aiVerdict?.confidence != null ? <p className="text-xs text-ink-2 tabular-nums">AI 판정 확신 {aiVerdict.confidence}%</p> : null}
        </div>
      </div>
    </Card>
  )
}

function Traffic({ radar, empty }: { radar: Radar | null; empty: ReactNode }) {
  if (!radar) return <Card title="사람과 봇">{empty}</Card>
  if (radar.available === false) return <Card title="사람과 봇"><p className="py-2 text-[13px] text-ink-2">AS{radar.asn} 통신망은 자료가 없어요.</p></Card>
  const human = radar.human.toFixed(1)
  const [tone, says]: [Tone, string] = radar.human >= 60 ? ['ok', '사람이 더 많아요'] : radar.human > 40 ? ['warn', '비슷해요'] : ['danger', '봇이 더 많아요']
  return (
    <Card title="사람과 봇">
      <div className="flex flex-1 flex-col justify-center gap-2 py-1">
        <div className="flex h-2 w-full gap-0.5 overflow-hidden rounded-full" role="img" aria-label={`사람 ${radar.human}%, 봇 ${radar.bot}%`}>
          <span className="h-full bg-ok" style={{ width: `${radar.human}%` }} />
          <span className="h-full flex-1 bg-danger" />
        </div>
        <p className="flex justify-between text-[13px] font-semibold tabular-nums">
          <span className="text-ok-text">사람 {human}%</span>
          <span className="text-danger-text">봇 {(100 - Number(human)).toFixed(1)}%</span>
        </p>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-ink-2">AS{radar.asn} 통신망 전체 · 최근 {radar.days}일</p>
          <State tone={tone}>{says}</State>
        </div>
      </div>
    </Card>
  )
}

function Usage({ lookup }: { lookup: Lookup }) {
  const type = snapshotOfLookup(lookup)?.type
  const { place } = lookup
  const where = [place.city, place.region, countryName(place.countryCode)].filter(Boolean).join(', ')
  const native = place.countryCode && lookup.registeredCountryCode ? place.countryCode === lookup.registeredCountryCode : null
  return (
    <Card title="사용 유형">
      <Rows>
        <Row label="위치">
          {where ? <Flagged code={place.countryCode}>{where}</Flagged> : unknown}
          {place.unsure ? <span className="block text-xs text-ink-2">자세한 도시는 확실하지 않아요</span>
            : place.accuracyKm ? <span className="block text-xs text-ink-2">반경 약 {count(place.accuracyKm)}km</span> : null}
        </Row>
        <Row label="등록 국가">
          <span className="flex flex-wrap items-center justify-end gap-2">
            <Flagged code={lookup.registeredCountryCode}>{countryName(lookup.registeredCountryCode) ?? '알 수 없음'}</Flagged>
            {native === null ? null : <State tone={native ? 'ok' : 'warn'}>{native ? '현지 IP' : '위치와 다름'}</State>}
          </span>
        </Row>
        <Row label="회선 종류">{typeLabel(type) ? <State tone={type === 'datacenter' ? 'warn' : type === 'public_service' ? 'plain' : 'ok'}>{typeLabel(type)}</State> : unknown}</Row>
        <Row label="회사 유형">{companyType(lookup.companyType) ? <span className="font-medium">{companyType(lookup.companyType)}</span> : unknown}</Row>
        <Row label="통신사·회사">{lookup.companyName ?? lookup.isp ?? lookup.asOrganization ?? unknown}</Row>
        {lookup.publicService?.service ? <Row label="서비스">{lookup.publicService.service}</Row> : null}
      </Rows>
    </Card>
  )
}

function Risks({ lookup }: { lookup: Lookup }) {
  return (
    <Card title="위험 탐지">
      <Rows>
        <Row label="VPN"><Found value={lookup.flags.vpn} /></Row>
        <Row label="프록시"><Found value={lookup.flags.proxy} /></Row>
        <Row label="Tor"><Found value={lookup.flags.tor} /></Row>
        <Row label="크롤러·봇"><Found value={lookup.flags.crawler} tone="warn" /></Row>
        <Row label="데이터센터"><Found value={lookup.flags.datacenter} tone="warn" /></Row>
      </Rows>
    </Card>
  )
}

function Threats({ lookup, lists }: { lookup: Lookup; lists: Blocklists | null }) {
  const { threats, level, score } = lookup.abuser
  const marked = threats.length > 0 || lookup.flags.abuser === true
  const word = abuserLevel(level)
  const levelTone: Tone = level === 'elevated' || level === 'medium' ? 'warn' : level?.includes('high') ? 'danger' : 'ok'
  const answered = lists?.supported ? lists.lists.length - lists.counts.unchecked : 0
  const listed = lists?.supported ? lists.counts.listed : 0
  return (
    <Card title="위협 정보">
      <Rows>
        <Row label="위험 표시">
          {marked ? <State tone="danger">{threats.length ? `위협 ${threats.length}건` : '악용 신고 있음'}</State>
            : lookup.flags.abuser === null ? <State tone="plain">확인 못 함</State> : <State tone="ok">뚜렷한 위협 없음</State>}
        </Row>
        <Row label="악용 정도">{word ? <State tone={levelTone}>{word}{score ? ` · ${score}` : ''}</State> : unknown}</Row>
        <Row label="차단 목록">
          {answered ? <State tone={listed ? 'danger' : 'ok'}>{listed ? `${answered}곳 중 ${listed}곳에 있음` : `${answered}곳 모두 없음`}</State> : <State tone="plain">확인 못 함</State>}
        </Row>
        <Row label="경로 등록 (RPKI)">
          {lookup.rpki ? <State tone={lookup.rpki === 'valid' ? 'ok' : lookup.rpki === 'invalid' ? 'warn' : 'plain'}>{rpkiText(lookup.rpki)}</State> : unknown}
        </Row>
      </Rows>
    </Card>
  )
}

function Technical({ lookup }: { lookup: Lookup }) {
  return (
    <Card title="기술 정보">
      <Rows>
        <Row label="IP 대역">
          {lookup.range ? <span className="font-mono text-xs">{lookup.range.first} – {lookup.range.last} (/{lookup.range.prefix})</span> : lookup.cidr ? <span className="font-mono text-xs">{lookup.cidr}</span> : unknown}
        </Row>
        <Row label="네트워크">{lookup.asn ? <>AS{lookup.asn}{lookup.asOrganization ? ` · ${lookup.asOrganization}` : ''}</> : unknown}</Row>
        {lookup.asnAllocated ? <Row label="네트워크 배정일">{formatDay(lookup.asnAllocated)}</Row> : null}
        {lookup.asnIpv4Count ? <Row label="네트워크 규모"><span className="tabular-nums">IPv4 {count(lookup.asnIpv4Count)}개</span></Row> : null}
        <Row label="역방향 DNS">{lookup.rdns ? <span className="font-mono text-xs">{lookup.rdns}</span> : <span className="text-ink-3">없음</span>}</Row>
      </Rows>
    </Card>
  )
}

/** What the lookup says of the address, as cards an administrator reads at a glance: colour first, words with it. */
export function AddressCards({ lookup, radar, lists, trafficEmpty }: { lookup: Lookup; radar: Radar | null; lists: Blocklists | null; trafficEmpty: ReactNode }) {
  return (
    <div className="@container">
      <div className="grid gap-3 @xl:grid-cols-2">
        <Score lookup={lookup} />
        <Traffic radar={radar} empty={trafficEmpty} />
        <Usage lookup={lookup} />
        <Risks lookup={lookup} />
        <Threats lookup={lookup} lists={lists} />
        <Technical lookup={lookup} />
      </div>
    </div>
  )
}
