import { useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { CopyButton } from '@/components/copy-button'
import { Button } from '@/components/ui/button'
import { ERROR_KINDS } from '@/lib/error-kind'
import { reportLine, stampOf } from '@/lib/trace'

/**
 * Where a person lands whose sign-in request was broken, expired or not allowed. It sends nobody
 * anywhere by itself, so it can never go round with the sign-in. An unknown email never leads here.
 */
export function ErrorPage() {
  const { code, trace = null } = useSearch({ from: '/error' })
  const [at] = useState(() => Date.now())
  const { title, text } = ERROR_KINDS[code]
  return (
    <AuthShell
      title={title}
      description={text}
      badge={
        <span aria-hidden="true" className="absolute -right-[9px] -bottom-[9px] grid size-6.5 place-items-center rounded-full bg-(--auth-card)">
          <span className="auth-badge" />
        </span>
      }
    >
      <div className="flex flex-col gap-2">
        {/* The home page starts a sign-in of its own when nobody is signed in. */}
        <Button type="button" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
          WorkPass 홈으로
        </Button>
        {window.history.length > 1 ? (
          <Button type="button" variant="outline" size="lg" className="w-full" onClick={() => window.history.back()}>
            이전 페이지로
          </Button>
        ) : null}
      </div>
      <div className="mt-1.5 flex items-center justify-between gap-3 border-t pt-4 text-xs leading-[1.55] text-ink-2">
        <dl className="min-w-0 [&_dd]:inline [&_dt]:inline">
          <div>
            <dt>오류 코드 </dt>
            <dd><code className="wrap-anywhere text-ink">{code}</code></dd>
          </div>
          {trace ? (
            <div>
              <dt>추적 코드 </dt>
              <dd><code className="wrap-anywhere text-ink">{trace}</code></dd>
            </div>
          ) : null}
          <div>
            <dt>발생 시각 </dt>
            <dd>{stampOf(at)}</dd>
          </div>
        </dl>
        <CopyButton text={reportLine(code, trace, at)} label="오류 정보 복사" size="sm" />
      </div>
    </AuthShell>
  )
}
