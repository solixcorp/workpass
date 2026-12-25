import { Link } from '@tanstack/react-router'
import { RefreshCwIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import { cn } from 'cn'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Fact, Facts, Nothing, Section } from '@/features/admin/user-detail/shared'
import { ApiError } from '@/lib/api'
import { formatDateTime, formatDay, formatWhen } from '@/lib/format'
import { useAdminAccess } from '@/lib/use-admin-access'
import {
  ageText, CATEGORY, companyType, countryName, FAILURE_TEXT, firstAnswer, HEAT_MODE, LIST_ABOUT, LIST_STATE, listsSentence, PING_PLACES, reasonText,
  shortSummary, snapshotOfLookup,
} from './labels'
import { AddressCards } from './address-cards'
import { addressPath, useAddressActions, useAddressReport } from './network-data'
import type { AddressReport, Bgp, Blocklists, Companies, Heat, ListState, Lookup, Ping, Section as Part } from './types'

const METHODS: Record<string, string> = { password: '비밀번호', passkey: '패스키', email: '이메일 코드', sms: '문자 코드' }
const count = (value: number) => value.toLocaleString('ko-KR')

/** "3시간 전 확인", or how old what is shown is and why it could not be asked again. */
function Age({ part }: { part: Part<unknown> }) {
  if (part.state === 'unsupported') return null
  const age = ageText(part.fetchedAt)
  const why = part.failure ? FAILURE_TEXT[part.failure] : null
  if (!age) return <span className="text-xs text-ink-3">{why ? `확인 못 함 · ${why}` : '아직 확인 전'}</span>
  return (
    <span className={cn('text-xs whitespace-nowrap', part.state === 'stale' ? 'text-warn-text' : 'text-ink-3')} title={part.fetchedAt ? formatDateTime(part.fetchedAt) : undefined}>
      {age} 확인{part.state === 'stale' ? ' · 지난 정보' : ''}
    </span>
  )
}

/** A section's body when the service has nothing for it (yet). */
function Empty({ part, checking, what }: { part: Part<unknown>; checking: boolean; what: string }) {
  if (part.state === 'unsupported') return <Nothing>IPv6 주소는 {what} 자료가 없어요.</Nothing>
  if (checking) return <Skeleton className="h-10 w-full rounded-md" />
  const why = part.failure ? FAILURE_TEXT[part.failure] : null
  return <Nothing>{why ? `ip.net.coffee가 ${why}. 나중에 다시 확인해요.` : '아직 받은 정보가 없어요.'}</Nothing>
}

function Bar({ share, className }: { share: number; className?: string }) {
  return (
    <span className="block h-1.5 w-full overflow-hidden rounded-full bg-surface-3" aria-hidden="true">
      <span className={cn('block h-full rounded-full bg-ink-3', className)} style={{ width: `${Math.max(1.5, Math.min(100, share))}%` }} />
    </span>
  )
}

const STATE_TONE: Record<ListState, 'destructive' | 'secondary' | 'outline' | 'warning' | 'success'> = {
  listed: 'destructive', mixed: 'warning', policy: 'success', good: 'success', clear: 'success', unchecked: 'outline',
}

function Lists({ data }: { data: Extract<Blocklists, { supported: true }> }) {
  return (
    <>
      <p className="text-[13px] text-pretty text-ink">{listsSentence(data.counts)}</p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>목록</TableHead>
            <TableHead className="w-32">결과</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.lists.map((list) => (
            <TableRow key={list.zone}>
              <TableCell className="whitespace-normal">
                <span className="font-medium text-ink">{list.engine}</span>
                <span className="block text-xs text-ink-2">{LIST_ABOUT[list.zone] ?? (list.category && CATEGORY[list.category] ? `${CATEGORY[list.category]} 목록` : '차단 목록')}</span>
                {list.reasons.map((reason) => (
                  <span key={`${reason.key}-${reason.code}`} className={cn('mt-0.5 block text-xs', list.state === 'listed' ? 'text-danger-text' : 'text-ink-2')}>
                    {reasonText(reason.key, reason.code)}
                  </span>
                ))}
              </TableCell>
              <TableCell className="align-top">
                <Badge variant={STATE_TONE[list.state]}>{LIST_STATE[list.state]}</Badge>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </>
  )
}

function Activity({ heat }: { heat: Extract<Heat, { supported: true }> }) {
  const mode = heat.mode ? HEAT_MODE[heat.mode] : undefined
  const max = Math.max(1, ...heat.days.map((entry) => entry.value))
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-ink">
        {mode ? <span>요즘 흐름: <span className="font-medium">{mode.label}</span></span> : null}
        {heat.change !== null ? <span className="tabular-nums">최근 7일은 그 전 7일보다 {heat.change > 0 ? '+' : ''}{heat.change}%</span> : null}
      </p>
      <div className="flex h-20 items-end gap-1" role="img" aria-label={heat.days.map((entry) => `${formatDay(entry.day)} ${entry.value}`).join(', ')}>
        {heat.days.map((entry) => (
          <span key={entry.day} className="flex h-full min-w-0 flex-1 items-end" title={`${formatDay(entry.day)} · ${entry.value}`}>
            <span className={cn('w-full rounded-t-sm', heat.peak?.day === entry.day ? 'bg-ok' : 'bg-ok/35')} style={{ height: `${Math.max(4, (entry.value / max) * 100)}%` }} />
          </span>
        ))}
      </div>
      <p className="flex justify-between text-xs text-ink-3 tabular-nums">
        <span>{heat.days[0] ? formatDay(heat.days[0].day) : ''}</span>
        <span>{heat.days.at(-1) ? formatDay(heat.days.at(-1)!.day) : ''}</span>
      </p>
      <p className="text-xs text-pretty text-ink-3">
        이 주소가 속한 /24 대역의 관심도 흐름이에요. 상대값이라 실제 접속 횟수가 아니에요.{mode ? ` ${mode.about}` : ''}
      </p>
    </div>
  )
}

function Route({ bgp }: { bgp: Bgp }) {
  const peers = (title: string, list: Bgp['upstreams'], via = false) => list.length ? (
    <div className="flex flex-col gap-1">
      <h3 className="text-xs font-medium text-ink-2">{title}</h3>
      <ul className="flex flex-col divide-y border-y">
        {list.map((peer) => (
          <li key={`${peer.asn}-${peer.via ?? ''}`} className="grid grid-cols-[minmax(0,1fr)_4.5rem] items-center gap-x-3 px-2 py-1.5 text-[13px] sm:grid-cols-[minmax(0,1fr)_8rem_3.5rem]">
            <span className="min-w-0">
              <span className="font-mono text-xs text-ink-2">AS{peer.asn}</span> <span className="text-ink">{peer.name ?? '이름 없음'}</span>
              {peer.tier1 ? <span className="ml-1.5 text-xs text-ink-3">대형 백본</span> : null}
              {via && peer.via ? <span className="ml-1.5 text-xs text-ink-3">AS{peer.via} 거쳐</span> : null}
            </span>
            <span className="max-sm:hidden"><Bar share={peer.share ?? 0} /></span>
            <span className="text-right text-ink-2 tabular-nums">{peer.share !== null ? `${peer.share}%` : '—'}</span>
          </li>
        ))}
      </ul>
    </div>
  ) : null
  return (
    <div className="flex flex-col gap-3">
      <Facts>
        <Fact label="알린 대역">{bgp.prefix ? <span className="font-mono">{bgp.prefix}</span> : '알 수 없음'}</Fact>
        <Fact label="대역을 알린 곳">{bgp.origins.length ? bgp.origins.map((origin) => `AS${origin.asn} ${origin.name ?? ''}`.trim()).join(', ') : '알 수 없음'}</Fact>
        {bgp.paths !== null ? <Fact label="관찰한 경로">{count(bgp.paths)}개</Fact> : null}
      </Facts>
      {peers('바로 위 연결 · 경로 비율', bgp.upstreams)}
      {peers('그다음 연결', bgp.second.slice(0, 8), true)}
    </div>
  )
}

function SameNetwork({ data }: { data: Companies }) {
  const [all, setAll] = useState(false)
  const shown = all ? data.companies : data.companies.slice(0, 8)
  return (
    <div className="flex flex-col gap-2">
      <ul className="flex flex-col divide-y border-y">
        {shown.map((company) => (
          <li key={`${company.name}-${company.type ?? ''}`} className="flex items-baseline justify-between gap-3 px-2 py-1.5 text-[13px]">
            <span className="min-w-0 wrap-anywhere text-ink">
              {company.name}
              {companyType(company.type) ? <span className="ml-1.5 text-xs text-ink-3">{companyType(company.type)}</span> : null}
            </span>
            {company.count !== null ? <span className="shrink-0 text-ink-2 tabular-nums">{count(company.count)}</span> : null}
          </li>
        ))}
      </ul>
      {data.companies.length > shown.length ? (
        <Button variant="outline" size="sm" className="self-start max-sm:min-h-10" onClick={() => setAll(true)}>{data.companies.length - shown.length}곳 더 보기</Button>
      ) : null}
      <p className="text-xs text-pretty text-ink-3">AS{data.asn} 통신망의 주소를 조직별로 센 수예요{data.total ? ` (모두 ${count(data.total)}개)` : ''}.</p>
    </div>
  )
}

function Latency({ ip, part, canProbe }: { ip: string; part: Part<Ping>; canProbe: boolean }) {
  const { ping } = useAddressActions(ip)
  const data = part.data
  const values = data ? Object.values(data.results).filter((value): value is number => typeof value === 'number') : []
  const max = Math.max(1, ...values)
  return (
    <div className="flex flex-col gap-2.5">
      <p className="text-[13px] text-pretty text-ink-2">
        누르면 해외 서버 8곳이 이 주소로 ping을 보내요. 가정용 공유기는 보통 답하지 않아요.
      </p>
      {canProbe ? (
        <Button
          variant="outline"
          size="sm"
          className="self-start max-sm:min-h-10"
          disabled={ping.isPending}
          onClick={() => ping.mutate(undefined, { onError: (error) => toast.error(error instanceof ApiError ? error.message : '재지 못했어요.') })}
        >
          {ping.isPending ? <Spinner data-icon="inline-start" /> : null}
          {data ? '다시 재기' : '응답 속도 재기'}
        </Button>
      ) : null}
      {data ? (
        <ul className="flex flex-col divide-y border-y">
          {Object.entries(PING_PLACES).map(([node, place]) => {
            const value = data.results[node]
            return (
              <li key={node} className="grid grid-cols-[minmax(0,1fr)_5.5rem] items-center gap-x-3 px-2 py-1.5 text-[13px] sm:grid-cols-[10rem_minmax(0,1fr)_5.5rem]">
                <span className="text-ink">{place}</span>
                <span className="max-sm:hidden">{typeof value === 'number' ? <Bar share={(value / max) * 100} /> : null}</span>
                <span className="text-right text-ink-2 tabular-nums">
                  {typeof value === 'number' ? `${value}ms` : data.pending.includes(node) ? '재는 중' : '응답 없음'}
                </span>
              </li>
            )
          })}
        </ul>
      ) : null}
    </div>
  )
}

function History({ report, lookup }: { report: AddressReport; lookup: Lookup | null }) {
  const source = lookup?.history
  const lines: Array<{ at: string; text: string; ours: boolean }> = []
  for (const stretch of report.known) {
    lines.push({
      at: stretch.from,
      ours: true,
      text: `${shortSummary(stretch.snapshot) ?? '알 수 없음'}${stretch.signIns > 1 ? ` (로그인 ${stretch.signIns}번, ${formatDay(stretch.to)}까지)` : ' (로그인 1번)'}`,
    })
  }
  for (const entry of source?.asns ?? []) lines.push({ at: entry.seenAt, ours: false, text: `네트워크 ${[entry.asn ? `AS${entry.asn}` : null, entry.organization].filter(Boolean).join(' ')}` })
  for (const entry of source?.companies ?? []) lines.push({ at: entry.seenAt, ours: false, text: `회사 ${entry.name}${companyType(entry.type) ? ` (${companyType(entry.type)})` : ''}` })
  for (const entry of source?.locations ?? []) lines.push({ at: entry.seenAt, ours: false, text: `위치 ${[entry.city, entry.region, countryName(entry.countryCode)].filter(Boolean).join(', ')}` })
  lines.sort((a, b) => b.at.localeCompare(a.at))
  if (!lines.length) return <Nothing>아직 기록이 없어요.</Nothing>
  return (
    <ul className="flex flex-col divide-y border-y">
      {lines.slice(0, 30).map((line, index) => (
        <li key={index} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 px-2 py-1.5 text-[13px] sm:grid-cols-[8rem_minmax(0,1fr)_7rem]">
          <span className="text-ink-2 tabular-nums" title={formatDateTime(line.at)}>{formatDay(line.at)}</span>
          <span className="min-w-0 wrap-anywhere text-ink">{line.text}</span>
          <span className="text-xs text-ink-3 max-sm:col-start-2">{line.ours ? '우리 로그인 기록' : '외부 기록'}</span>
        </li>
      ))}
    </ul>
  )
}

function People({ report }: { report: AddressReport }) {
  const { signIns } = report
  if (!signIns.total) return <Nothing>이 주소로 로그인한 사람이 없어요.</Nothing>
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>사람</TableHead>
          <TableHead className="max-md:hidden">시각</TableHead>
          <TableHead className="max-md:hidden">기기·방식</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {signIns.recent.map((row) => (
          <TableRow key={row.loginId}>
            <TableCell className="whitespace-normal">
              <Link to="/admin/users/$id" params={{ id: row.userId }} className="font-medium text-ink underline-offset-4 hover:underline">
                {row.name || row.email || '삭제된 사용자'}
              </Link>
              {row.email && row.name ? <span className="block text-xs text-ink-3">{row.email}</span> : null}
              <span className="mt-0.5 flex flex-wrap gap-x-2.5 text-xs text-ink-2 md:hidden">
                <Link to="/admin/users/$id/sign-ins/$loginId" params={{ id: row.userId, loginId: row.loginId }} className="underline-offset-4 hover:underline">{formatWhen(row.at)}</Link>
                <span>{row.device}</span>
              </span>
            </TableCell>
            <TableCell className="text-ink-2 tabular-nums max-md:hidden" title={formatDateTime(row.at)}>
              <Link to="/admin/users/$id/sign-ins/$loginId" params={{ id: row.userId, loginId: row.loginId }} className="underline-offset-4 hover:underline">{formatWhen(row.at)}</Link>
            </TableCell>
            <TableCell className="whitespace-normal text-ink-2 max-md:hidden">{[row.device, METHODS[row.method ?? ''] ?? null].filter(Boolean).join(' · ')}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function Block({ title, about, part, action, children }: { title: string; about?: ReactNode; part?: Part<unknown>; action?: ReactNode; children: ReactNode }) {
  return (
    <Section
      title={title}
      about={about}
      action={part || action ? <span className="flex items-center gap-2">{action}{part ? <Age part={part} /> : null}</span> : undefined}
    >
      {children}
    </Section>
  )
}

/** Everything known of one address, in the order an administrator reads it: the first line answers. */
export function AddressBody({ ip, report, headless = false }: { ip: string; report: AddressReport; headless?: boolean }) {
  const { can } = useAdminAccess()
  const { refresh } = useAddressActions(ip)
  const { sections, checking } = report
  const lookup = sections.lookup.data
  const snapshot = snapshotOfLookup(lookup)
  const dnsbl = sections.dnsbl.data
  const listed = dnsbl?.supported ? dnsbl.counts.listed : 0
  const answer = firstAnswer(snapshot, listed)
  const canRefresh = report.lookupOn && can('POST', `${addressPath(ip)}/refresh`)
  const wait = (kind: keyof AddressReport['sections']) => checking.includes(kind)
  // The first line comes from the lookup, so its age is the one that counts.
  const lastChecked = sections.lookup.fetchedAt
  return (
    <div className="flex flex-col gap-7">
      <div className="flex flex-col gap-2">
        {!headless ? (
          <p className="text-lg leading-snug font-medium text-pretty text-ink">
            {answer ?? (checking.length ? '이 주소를 확인하고 있어요.' : '아직 이 주소의 정보를 받지 못했어요.')}
          </p>
        ) : null}
        <p className="flex flex-wrap items-center gap-x-1.5 text-[13px] text-ink-2">
          <span>{lastChecked ? `마지막 확인 ${ageText(lastChecked)}` : '확인 전'}</span>
          {canRefresh ? (
            <>
              <span aria-hidden="true">·</span>
              <Button
                variant="link"
                size="xs"
                className="h-auto min-h-10 px-0 text-[13px] text-ink underline! underline-offset-4 sm:min-h-0"
                disabled={refresh.isPending}
                onClick={() => refresh.mutate(undefined, {
                  onSuccess: () => toast.success('다시 확인했어요.'),
                  onError: (error) => toast.error(error instanceof ApiError ? error.message : '다시 확인하지 못했어요.'),
                })}
              >
                {refresh.isPending ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
                다시 확인
              </Button>
            </>
          ) : null}
          {checking.length ? <span className="flex items-center gap-1 text-ink-3"><Spinner className="size-3" /> 확인하는 중</span> : null}
        </p>
        {!report.lookupOn ? (
          <Alert role="note"><AlertDescription>설정에서 외부 조회가 꺼져 있어요. 전에 받아 둔 정보만 보여요.</AlertDescription></Alert>
        ) : report.pausedUntil ? (
          <Alert role="note"><AlertDescription>ip.net.coffee가 요청을 받지 않아서 {formatWhen(report.pausedUntil)}까지 묻지 않아요. 받아 둔 정보를 보여 줘요.</AlertDescription></Alert>
        ) : sections.lookup.state === 'stale' && sections.lookup.failure ? (
          <Alert role="note"><AlertDescription>ip.net.coffee가 {FAILURE_TEXT[sections.lookup.failure] ?? '답하지 않았어요'}. {ageText(sections.lookup.fetchedAt)}에 받은 정보를 보여 줘요.</AlertDescription></Alert>
        ) : null}
      </div>

      {lookup ? (
        <AddressCards
          lookup={lookup}
          radar={sections.radar.data}
          lists={dnsbl}
          trafficEmpty={<Empty part={sections.radar} checking={wait('radar') || wait('lookup')} what="비율" />}
        />
      ) : <Empty part={sections.lookup} checking={wait('lookup')} what="정보" />}

      <Block title="차단 목록" part={sections.dnsbl}>
        {dnsbl?.supported ? <Lists data={dnsbl} /> : <Empty part={dnsbl && !dnsbl.supported ? { ...sections.dnsbl, state: 'unsupported' } : sections.dnsbl} checking={wait('dnsbl')} what="차단 목록" />}
      </Block>

      <Block title="최근 14일 활동" part={sections.heat}>
        {sections.heat.data?.supported ? <Activity heat={sections.heat.data} /> : <Empty part={sections.heat.data && !sections.heat.data.supported ? { ...sections.heat, state: 'unsupported' } : sections.heat} checking={wait('heat')} what="활동" />}
      </Block>

      <Block title="연결 경로" part={sections.bgp}>
        {sections.bgp.data ? <Route bgp={sections.bgp.data} /> : <Empty part={sections.bgp} checking={wait('bgp')} what="경로" />}
      </Block>

      <Block title="같은 통신망의 회사" part={sections.asncos}>
        {sections.asncos.data?.companies.length ? <SameNetwork data={sections.asncos.data} /> : <Empty part={sections.asncos} checking={wait('asncos') || wait('lookup')} what="회사 목록" />}
      </Block>

      <Block title="해외 응답 속도" part={sections.ping.data ? sections.ping : undefined}>
        <Latency ip={ip} part={sections.ping} canProbe={report.lookupOn && can('POST', `${addressPath(ip)}/ping`)} />
      </Block>

      <Block title="기록">
        <History report={report} lookup={lookup} />
      </Block>

      <Block
        title="이 주소로 로그인한 사람"
        about={report.signIns.total ? `우리 로그인 기록으로 ${count(report.signIns.people)}명이 ${count(report.signIns.total)}번 로그인했어요${report.signIns.firstAt ? `. 처음은 ${formatDay(report.signIns.firstAt)}` : ''}.` : undefined}
      >
        <People report={report} />
      </Block>
    </div>
  )
}

/** The report of one address, loading and failing as the page and the popup both need. */
export function AddressReportView({ ip, headless = false, children }: { ip: string; headless?: boolean; children?: (report: AddressReport) => ReactNode }) {
  const query = useAddressReport(ip)
  if (query.isPending) {
    return (
      <div className="flex flex-col gap-3">
        <Skeleton className="h-6 w-3/4 rounded-md" />
        <Skeleton className="h-24 w-full rounded-md" />
        <Skeleton className="h-24 w-full rounded-md" />
      </div>
    )
  }
  if (query.error) {
    const code = query.error instanceof ApiError ? (query.error.body as { code?: unknown } | null)?.code : null
    const text = code === 'address_not_seen' ? '우리 기록에 없는 주소라서 조회하지 않아요.'
      : code === 'not_public_address' ? '내부 주소라 조회하지 않아요.'
        : code === 'invalid_address' ? 'IP 주소를 읽을 수 없어요.'
          : '주소 정보를 불러오지 못했어요.'
    return <Alert variant={code ? 'default' : 'destructive'}><AlertDescription>{text}</AlertDescription></Alert>
  }
  return (
    <>
      {children?.(query.data)}
      <AddressBody ip={ip} report={query.data} headless={headless} />
    </>
  )
}

