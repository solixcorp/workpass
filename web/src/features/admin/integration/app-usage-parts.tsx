import type { ReactNode } from 'react'
import { Flagged } from '@/components/country-flag'
import { IpAddress } from '@/features/network/ip-address'
import { countryName } from '@/features/network/labels'
import { namedPlace } from '@/features/security/sessions'
import { formatDateTime, formatWhen } from '@/lib/format'
import { channelLabel, methodLabel, outcomeOf, refusalOf } from './app-usage-labels'

type Network = { ip: string | null; country: string | null; region: string | null; city: string | null; device: string | null }
export type UsageEvent = Network & { id: string; userId: string; name: string; email: string; at: string; kind: string; method: string | null; reason: string | null }
export type AppPerson = Network & { id: string; name: string; email: string; firstAt: string | null; lastAt: string | null; count: number;
  method: string | null; access: Partial<Record<'token' | 'grant' | 'consent' | 'session', number>>; grantIds?: string[] }
export type Visibility = { people: boolean; values: boolean }
export type Usage = { visibility: Visibility; people: AppPerson[]; events: UsageEvent[]; total: number; clientId: string | null;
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

export function EventList({ events }: { events: UsageEvent[] }) {
  if (!events.length) return <RecordingEmpty>앱을 열거나 로그인에 성공한 기록과 거절된 이유가 여기에 표시돼요.</RecordingEmpty>
  return <ul className="divide-y border-y">
    {events.map((event) => {
      const outcome = outcomeOf(event)
      return <li key={event.id} className="flex flex-wrap justify-between gap-x-4 gap-y-1 py-2.5 text-sm">
        <div className="min-w-0 wrap-anywhere">
          <span className={event.reason ? 'font-medium text-danger-text' : 'text-ink-2'}>{outcome}</span>
          {event.method ? <span className="ml-2 text-xs text-ink-3">{methodLabel(event.method)}</span> : null}
          {event.reason ? <p className="mt-1 text-xs text-ink-2">{refusalOf(event.reason)}</p> : null}
          {event.device || event.ip || event.country ? <div className="mt-1 flex flex-wrap gap-x-2 text-xs text-ink-2">{event.device}<Place event={event} /></div> : null}
        </div>
        <time dateTime={event.at} title={formatDateTime(event.at)} className="text-xs text-ink-3">{formatWhen(event.at)}</time>
      </li>
    })}
  </ul>
}
