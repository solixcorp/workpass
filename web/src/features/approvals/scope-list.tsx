import { scopeLabel } from './scopes'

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
