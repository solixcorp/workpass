import type { ReactNode } from 'react'
import { Flagged } from '@/components/country-flag'
import { IpAddress } from '@/features/network/ip-address'
import { countryName } from '@/features/network/labels'
import { namedPlace } from '@/features/security/sessions'
import { formatDateTime, formatWhen } from '@/lib/format'
import { channelLabel, methodLabel } from './app-usage-labels'

type Network = { ip: string | null; country: string | null; region: string | null; city: string | null; device: string | null }
export type UsageEvent = Network & { id: string; userId: string; name: string; email: string; at: string; kind: string; method: string | null; reason: string | null }
export type AppPerson = Network & { id: string; name: string; email: string; firstAt: string | null; lastAt: string | null; count: number;
  method: string | null; access: Partial<Record<'token' | 'grant' | 'consent' | 'session', number>>; grantIds?: string[] }
export type Visibility = { people: boolean; values: boolean }
export type Usage = { visibility: Visibility; people: AppPerson[]; events: UsageEvent[]; hasMore: boolean; clientId: string | null;
  totals: { people7: number; people30: number; signIns30: number; openings30: number; lastAt: string | null } }
export type Field = { name: string; label: string; value?: unknown }
export type DisclosureSummary = { fields: Array<Field & { channel: string; lastAt?: string }> }
export type DisclosureHistory = { records: Array<{ channel: string; firstAt: string; lastAt: string; count: number;
  fields: Field[]; valuesUnavailable?: boolean }>; hasMore: boolean }

export function UsageSection({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return <section className="min-w-0 space-y-2.5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="text-[15px] font-semibold">{title}</h2>
      {action}
    </div>
    {children}
  </section>
}

export function RecordingEmpty({ children }: { children: ReactNode }) {
  return <p className="border-y py-3 text-sm text-ink-2">{children} <span className="text-ink-3">이 기능을 켠 뒤부터 기록돼요.</span></p>
}

const reasons = new Map([
  ['mfa-required', '2차 인증이 필요해요'], ['mfa_required', '2차 인증이 필요해요'], ['step_up_required', '추가 확인이 필요해요'],
  ['step-up-or-inactive', '계정이 비활성 상태이거나 추가 확인이 필요해요'], ['location-denied', '앱을 열 수 있는 장소가 아니에요'],
  ['location_denied', '앱을 열 수 있는 장소가 아니에요'], ['session-location-changed', '로그인한 장소가 바뀌었어요'],
  ['device_risk_denied', '기기를 안전한 것으로 확인하지 못했어요'], ['device_posture_denied', '기기가 앱의 보안 요건에 맞지 않아요'],
  ['external-organization-restricted', '외부 조직에 허용된 앱이 아니에요'], ['external_organization_restricted', '외부 조직에 허용된 앱이 아니에요'],
  ['app-policy-denied', '앱에 설정된 접근 조건에 맞지 않아요'], ['inline-hook-denied', '연결된 확인 규칙이 접근을 거절했어요'],
  ['application_not_registered', '사용할 수 있는 앱으로 등록되지 않았어요'], ['consent-denied', '사용자가 정보 전달에 동의하지 않았어요'],
  ['replayed-request', '이미 처리한 로그인 요청이에요'], ['no-nameid', '사용자를 식별할 정보가 없어요'],
  ['invalid-session-time', '로그인 세션이 유효하지 않아요'], ['oversized-context', '로그인 요청 정보가 허용된 크기를 넘었어요'],
  ['wrong-number', '화면에 표시된 번호와 선택한 번호가 달라요'],
])

export function Place({ event }: { event: Network }) {
  const place = [event.city, event.region, countryName(event.country)].filter(Boolean).join(', ')
  return <div className="min-w-0 wrap-anywhere">
    {place ? <div><Flagged code={event.country}>{namedPlace(place)}</Flagged></div> : null}
    {event.ip ? <div className="text-xs"><IpAddress ip={event.ip} /></div> : !place ? <span className="text-ink-3">장소 기록 없음</span> : null}
  </div>
}

export function Channels({ fields }: DisclosureSummary) {
  const groups = new Map<string, DisclosureSummary['fields']>()
  for (const field of fields) {
    const entries = groups.get(field.channel)
    if (entries) entries.push(field)
    else groups.set(field.channel, [field])
  }
  return <ul className="divide-y border-y">
    {[...groups].map(([channel, entries]) => {
      const last = entries.map((field) => field.lastAt ?? '').sort().at(-1)
      return <li key={channel} className="py-2.5">
        <p className="flex flex-wrap gap-x-2.5 gap-y-1 text-sm">
          {entries.map((field) => <span key={field.name} className="min-w-0 wrap-anywhere">
            {field.label} <code className="text-xs text-ink-3">{field.name}</code>
          </span>)}
        </p>
        <p className="mt-1 text-xs text-ink-2">{channelLabel(channel)}{last ? ` · 마지막 ${formatWhen(last)}` : ''}</p>
      </li>
    })}
  </ul>
}

export function EventList({ events, showPerson = false }: { events: UsageEvent[]; showPerson?: boolean }) {
  if (!events.length) return <RecordingEmpty>앱을 열거나 로그인에 성공한 기록과 거절된 이유가 여기에 표시돼요.</RecordingEmpty>
  return <ul className="divide-y border-y">
    {events.map((event) => {
      const outcome = event.reason ? '거절됨' : event.kind === 'opening' ? '앱 열기' : event.kind === 'authorization'
        ? '로그인 승인' : event.kind === 'autofill' ? '자동 입력 정보 전달' : '로그인 성공'
      return <li key={event.id} className="flex flex-wrap justify-between gap-x-4 gap-y-1 py-2.5 text-sm">
        <div className="min-w-0 wrap-anywhere">
          {showPerson ? <span className="mr-2 font-medium">{event.name || event.email}</span> : null}
          <span className={event.reason ? 'font-medium text-danger-text' : 'text-ink-2'}>{outcome}</span>
          {event.method ? <span className="ml-2 text-xs text-ink-3">{methodLabel(event.method)}</span> : null}
          {event.reason ? <p className="mt-1 text-xs text-ink-2">{reasons.get(event.reason) ?? '접근 조건을 충족하지 못했어요'}</p> : null}
          {event.device || event.ip || event.country ? <div className="mt-1 flex flex-wrap gap-x-2 text-xs text-ink-2">{event.device}<Place event={event} /></div> : null}
        </div>
        <time dateTime={event.at} title={formatDateTime(event.at)} className="text-xs text-ink-3">{formatWhen(event.at)}</time>
      </li>
    })}
  </ul>
}
