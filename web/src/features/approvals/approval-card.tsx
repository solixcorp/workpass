import type { ReactNode } from 'react'
import { scopeLabel } from './scopes'

/** A small centred card for pages that ask a person to approve something. */
export function ApprovalCard({ children }: { children: ReactNode }) {
  return (
    // The sign-in card's frame: the pure base, one hairline card (20px radius, no shadow); on phones it is the page.
    <main className="flex min-h-svh items-center justify-center bg-background p-0 sm:p-6">
      <div className="flex w-full max-w-md flex-col gap-6 bg-background px-6 py-8 sm:rounded-xl sm:border sm:p-8">{children}</div>
    </main>
  )
}

export function ScopeList({ scopes }: { scopes: string[] }) {
  if (scopes.length === 0) return <p className="text-sm text-ink-2">내 신원 확인</p>
  return (
    <ul className="flex flex-col gap-3">
      {scopes.map((scope) => {
        const label = scopeLabel(scope)
        return (
          <li key={scope} className="flex flex-col gap-0.5">
            <span className="text-sm font-medium text-ink">{label.title}</span>
            {label.description ? <span className="text-[13px] text-ink-2">{label.description}</span> : <code className="w-fit rounded-xs bg-surface-2 px-1.5 font-mono text-xs text-ink-2">{scope}</code>}
          </li>
        )
      })}
    </ul>
  )
}
