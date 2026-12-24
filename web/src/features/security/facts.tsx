import { Fragment, type ReactNode } from 'react'
import { Badge } from '@/components/ui/badge'
import type { DeviceSession } from './lists'

/** The network an address belongs to, as the server tells it. */
export type Network = { asn: number; organization: string | null } | null
export type RiskReason = { label: string; severity: 'info' | 'warning' | 'danger' }
export type Risk = { level: DeviceSession['trust']['level']; score: number | null; reasons: readonly RiskReason[] }

export const networkText = (network: Network | undefined) => (network ? (network.organization ? `${network.organization} (AS${network.asn})` : `AS${network.asn}`) : null)

/** What is known about where and on what something happened: a name, then its value. What is not known says so. */
export function Facts({ items }: { items: ReadonlyArray<{ label: string; value: ReactNode }> }) {
  return (
    <dl className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-4 gap-y-2.5 text-sm leading-[1.45] sm:grid-cols-[7.5rem_minmax(0,1fr)]">
      {items.map(({ label, value }) => (
        <Fragment key={label}>
          <dt className="break-keep text-ink-2">{label}</dt>
          <dd className="min-w-0 break-keep wrap-anywhere text-ink">{value || <span className="text-ink-3">기록이 없어요</span>}</dd>
        </Fragment>
      ))}
    </dl>
  )
}

const LEVEL = {
  trusted: { label: '안전', variant: 'success' },
  normal: { label: '대체로 안전', variant: 'success' },
  review: { label: '확인 필요', variant: 'warning' },
  risky: { label: '위험', variant: 'destructive' },
} as const

/** The device's risk: the verdict, its score, and what raised it. */
export function RiskValue({ risk }: { risk: Risk | null }) {
  if (!risk || risk.level === 'unknown') return <span className="text-ink-3">평가한 기록이 없어요</span>
  const { label, variant } = LEVEL[risk.level]
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex flex-wrap items-center gap-2">
        <Badge variant={variant}>{label}</Badge>
        {risk.score !== null ? <span className="text-[13px] text-ink-2 tabular-nums">안전 점수 {risk.score}/100</span> : null}
      </span>
      {risk.reasons.length ? (
        <ul className="flex flex-col gap-0.5 text-[13px]">
          {risk.reasons.map((reason) => (
            <li key={reason.label} className={reason.severity === 'danger' ? 'text-danger-text' : reason.severity === 'warning' ? 'text-warn-text' : 'text-ink-2'}>
              {reason.label}
            </li>
          ))}
        </ul>
      ) : null}
    </span>
  )
}
