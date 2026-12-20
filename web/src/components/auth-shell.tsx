import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useState, type ReactNode } from 'react'
import { BrandMark } from '@/components/brand-mark'
import { Spinner } from '@/components/ui/spinner'
import { appBrandQuery } from '@/lib/app-brand'
import { loginConfigQuery } from '@/lib/fingerprint'

/** How a step comes in: the page's first arrival, or a move forward or back through the sign-in. */
export type AuthMotion = 'enter' | 'forward' | 'back'

/**
 * The sign-in screens, in Obelisk's auth language: the pure page with no card, one narrow column, a
 * small mark, a 28px heading and one muted line under it.
 *
 * Motion is short and never in the way (index.css, "Sign-in motion"): the page rises in once, row by
 * row; a new step slides in from the side it came from; nothing animates out and nothing waits for an
 * animation, so a step can be used the moment it shows. The column is anchored to the top so the
 * header stays put while steps of different heights swap under it.
 */
export function AuthShell({
  pending = false,
  identifier,
  heading,
  step = 0,
  direction = 'forward',
  children,
}: {
  /** Keep the header and show a spinner in place of the body (finishing, loading a step). */
  pending?: boolean
  /** The account being signed in; replaces the organization line once it is known. */
  identifier?: string
  /** A title for screens that are not a sign-in to one application. */
  heading?: string
  /** Changes whenever a new step is shown; the step then comes in from `direction`. */
  step?: number
  direction?: Exclude<AuthMotion, 'enter'>
  children?: ReactNode
}) {
  const { data } = useQuery(loginConfigQuery)
  // The sign-in belongs to the application that asked for it, not always to WorkPass.
  const { oq } = useSearch({ strict: false }) as { oq?: string }
  const brandQuery = useQuery({ ...appBrandQuery(oq ?? ''), enabled: Boolean(oq) })
  const app = brandQuery.data ?? data?.app

  // The motion belongs to the step, decided once when it changes: typing in a field must not replay it.
  const [shown, setShown] = useState<{ step: number; motion: AuthMotion }>({ step, motion: 'enter' })
  if (shown.step !== step) setShown({ step, motion: direction })

  // The whole screen arrives at once, header and body together.
  if (!data || !app || (Boolean(oq) && brandQuery.isPending)) return <AuthWait />

  return (
    <main className="flex min-h-svh flex-col items-center bg-background px-4 pt-[max(40px,10vh)] pb-12 sm:pt-[max(72px,17vh)]">
      {/* The heading may run wider than the 352px column so an app's name rarely has to wrap. */}
      <div className="flex w-full max-w-[440px] flex-col items-center gap-8">
        <header className="flex w-full flex-col items-center text-center">
          <div className="auth-enter mb-5">
            {app.icon ? (
              <span className="relative block size-11 overflow-hidden rounded-[12px] after:absolute after:inset-0 after:rounded-[12px] after:shadow-[inset_0_0_0_1px_var(--border)]">
                <img src={app.icon} alt="" className="size-full object-cover" />
              </span>
            ) : (
              <BrandMark className="size-9 text-ink" />
            )}
          </div>
          <div className="auth-enter flex w-full flex-col items-center" style={{ animationDelay: '60ms' }}>
            <h1 className="text-2xl leading-tight font-semibold tracking-[-0.02em] text-balance break-keep sm:text-display">
              {heading ?? app.signInTitle}
            </h1>
            {identifier ? (
              <p key={identifier} className="auth-swap mt-2 max-w-full truncate text-md font-medium text-ink">
                {identifier}
              </p>
            ) : (
              <p className="mt-2 text-md text-ink-2 text-balance break-keep">{data.organization.name}</p>
            )}
          </div>
        </header>
        {pending ? (
          <div className="flex justify-center py-6 text-ink-3">
            <Spinner className="wait-in" />
          </div>
        ) : (
          <div
            key={shown.step}
            className="auth-form auth-step flex w-full max-w-[352px] flex-col gap-6"
            data-motion={shown.motion}
          >
            {children}
          </div>
        )}
      </div>
    </main>
  )
}

/** Nothing on the pure page until the wait has taken a moment, then one small spinner (as index.html boots). */
export function AuthWait() {
  return (
    <main className="flex min-h-svh items-center justify-center bg-background text-ink-3">
      <Spinner className="wait-in" />
    </main>
  )
}

/** A step's own title and one muted line under it, above its fields. */
export function AuthStepHeading({ title, description }: { title: string; description?: string }) {
  return (
    // Sits a little closer to the fields it names than the 24px between the rest of a step.
    <div className="-mb-2 flex flex-col gap-1">
      <h2 className="text-md font-semibold text-ink">{title}</h2>
      {description ? <p className="text-sm leading-relaxed text-ink-2 text-pretty break-keep">{description}</p> : null}
    </div>
  )
}
