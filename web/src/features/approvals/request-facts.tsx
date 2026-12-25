import type { ReactNode } from 'react'

/** What is known of a request, right under the title: which app or device, from where, when, and the time left. */
export function RequestFacts({ rows }: { rows: Array<[label: string, value: ReactNode] | null> }) {
  return (
    <dl className="grid grid-cols-[4.5rem_1fr] gap-x-3 gap-y-1.5 rounded-lg bg-tint px-3.5 py-3 text-[13px]">
      {rows.map((row) => (row ? (
        <div key={row[0]} className="contents">
          <dt className="text-ink-2">{row[0]}</dt>
          <dd className="wrap-anywhere text-ink">{row[1]}</dd>
        </div>
      ) : null))}
    </dl>
  )
}
