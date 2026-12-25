import { useQuery } from '@tanstack/react-query'
import { Link, useSearch } from '@tanstack/react-router'
import { ShieldAlertIcon, ShieldCheckIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { activitySearch } from '@/features/me/activity-period'
import { enrollmentQuery } from '@/lib/mfa'
import { codesBy, methodOf, nextLabel, stepView } from './method-state'
import { protection, type NextStep } from './protection'
import { ROW_BUTTON } from './row'
import type { MethodView } from './views'

/** How the account stands, and the one thing to do about it. */
export function StateCard({ tone, title, text, action }: { tone: 'ok' | 'warn'; title: string; text: string; action?: ReactNode }) {
  const Icon = tone === 'warn' ? ShieldAlertIcon : ShieldCheckIcon
  return (
    <div role="status" className={cn('flex flex-wrap items-center gap-3 rounded-lg px-4 py-4', tone === 'warn' ? 'bg-warn-soft' : 'bg-tint')}>
      <Icon aria-hidden="true" className={cn('size-5 shrink-0', tone === 'warn' ? 'text-warn-text' : 'text-ok-text')} />
      <div className="flex min-w-0 flex-1 basis-60 flex-col">
        <p className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</p>
        <p className="text-[13px] text-pretty break-keep text-ink-2">{text}</p>
      </div>
      {action}
    </div>
  )
}

/** Leads to the page where the suggested method is set up. */
export function NextLink({ step, label, tone }: { step: NextStep | 'sms'; label: string; tone: 'ok' | 'warn' }) {
  return (
    <Button variant={tone === 'warn' ? 'default' : 'outline'} className={ROW_BUTTON} asChild>
      <Link to="/security" search={{ view: step } as never}>
        {label}
      </Link>
    </Button>
  )
}

/** While a second factor is owed no other page opens, so each method's page says how to get on. */
function Owed({ view }: { view: MethodView }) {
  const { data } = useQuery(enrollmentQuery)
  const [owed, setOwed] = useState(false)
  if (data?.mustEnroll && !owed) setOwed(true)

  if (!data) return null
  if (!data.mustEnroll) {
    if (!owed) return null
    return (
      <StateCard
        tone="ok"
        title="2차 인증을 설정했어요"
        text="이제 앱을 열 수 있어요."
        action={
          <Button className={ROW_BUTTON} asChild>
            <Link to="/">앱으로 가기</Link>
          </Button>
        }
      />
    )
  }
  const { tone, title, text, next } = protection(data, null)
  if (!next) return <StateCard tone={tone} title={title} text={text} />
  const here = view !== 'passkey' && view !== 'password' && view !== 'push' && methodOf(data, view === 'sms' ? 'otp' : view)?.state === 'available'
  if (here) return <StateCard tone={tone} title={title} text="설정을 마치면 앱을 열 수 있어요." />
  return <StateCard tone={tone} title={title} text="이 방법으로는 마칠 수 없어요. 다른 방법을 설정하세요." action={<NextLink step={stepView(next, codesBy(data))} label={nextLabel(next, codesBy(data))} tone={tone} />} />
}

/** A page behind one of the rows: the way back, what the method is, and how it stands. */
export function MethodFrame({ view, title, description, actions, children }: { view: MethodView; title: string; description: string; actions?: ReactNode; children: ReactNode }) {
  // Opened from the steps after a report: the way back leads to the next of them.
  const { report } = useSearch({ strict: false }) as { report?: unknown }
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        {report && typeof report === 'object' ? (
          <BackLink to="/activity" search={activitySearch(report as Record<string, unknown>)}>
            신고한 활동
          </BackLink>
        ) : (
          <BackLink to="/security">보안</BackLink>
        )}
        <PageHeader className="pt-0" title={title} description={description} actions={actions} />
      </div>
      <Owed view={view} />
      {children}
    </div>
  )
}

/** What is registered, or that nothing is. */
export function Registered({ title, empty, children }: { title: string; empty: string | null; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
      {empty ? <p className="text-[13px] text-ink-2">{empty}</p> : children}
    </section>
  )
}

export function LoadError({ text, query }: { text: string; query: { isFetching: boolean; refetch: () => unknown } }) {
  return (
    <Alert variant="destructive">
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        {text}
        <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={query.isFetching} onClick={() => void query.refetch()}>
          다시 불러오기
        </Button>
      </AlertDescription>
    </Alert>
  )
}
