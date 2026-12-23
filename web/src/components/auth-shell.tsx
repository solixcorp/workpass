import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { BrandMark } from '@/components/brand-mark'
import { OrganizationLogo } from '@/components/organization-logo'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { appBrandQuery, type AppBrand } from '@/lib/app-brand'
import { loginConfigQuery } from '@/lib/fingerprint'

/** How a step comes in: the page's first arrival, or a move forward or back through the sign-in. */
export type AuthMotion = 'enter' | 'forward' | 'back'

/** The account a step is about. Without `onChange` the pill only names it. */
export type AuthAccount = { identifier: string; onChange?: () => void; disabled?: boolean }

/**
 * The sign-in screens: one card on a barely tinted page. The organization sits on top of the card and
 * stays put; under its hairline each step has one centred title, one line about it, the account once it
 * is known, and then its fields or choices.
 *
 * Motion is short and never in the way (index.css, "Sign-in motion"): the page rises in once, row by
 * row; a new step slides in from the side it came from; nothing animates out and nothing waits for an
 * animation, so a step can be used the moment it shows. The card is anchored to the top so the
 * organization does not move while steps of different heights swap under it.
 */
export function AuthShell({
  pending = false,
  title,
  description,
  showApp = false,
  account,
  steady = false,
  step = 0,
  direction = 'forward',
  children,
}: {
  /** Keep the title and the account, and show a spinner in place of the rest (finishing, loading a step). */
  pending?: boolean
  title?: string
  description?: string
  /** Name the application being opened under the title, in place of a description. */
  showApp?: boolean
  account?: AuthAccount
  /** Hold a common height, for screens that swap steps in place. */
  steady?: boolean
  /** Changes whenever a new step is shown; the step then comes in from `direction`. */
  step?: number
  direction?: Exclude<AuthMotion, 'enter'>
  children?: ReactNode
}) {
  const config = useQuery(loginConfigQuery)
  // The sign-in belongs to the application that asked for it, not always to WorkPass.
  const { oq } = useSearch({ strict: false }) as { oq?: string }
  const brandQuery = useQuery({ ...appBrandQuery(oq ?? ''), enabled: Boolean(oq) })
  const app = brandQuery.data ?? config.data?.app
  const organization = config.data?.organization

  // The motion belongs to the step, decided once when it changes: typing in a field must not replay it.
  const [shown, setShown] = useState<{ step: number; motion: AuthMotion }>({ step, motion: 'enter' })
  if (shown.step !== step) setShown({ step, motion: direction })

  // The whole screen arrives at once. If the config cannot be read, the card still shows, without its top.
  if (config.isPending || (Boolean(oq) && brandQuery.isPending)) return <AuthWait />

  return (
    <main className="auth-page flex min-h-svh flex-col items-center px-4 pt-[max(24px,6vh)] pb-8 sm:pt-[max(44px,11vh)]">
      <div className="auth-card auth-enter w-full max-w-[400px] rounded-xl">
        {organization ? (
          <div className="flex flex-col items-center gap-2.5 border-b px-6 pt-6 pb-5 text-center">
            <OrganizationLogo src={organization.logo ?? null} />
            <p className="max-w-full text-lg leading-tight font-semibold tracking-[-0.02em] text-balance wrap-anywhere text-ink">
              {organization.name}
            </p>
          </div>
        ) : null}
        <div
          key={shown.step}
          className={cn('auth-form auth-step flex flex-col gap-3.5 px-5 pt-7 pb-7 sm:px-8 sm:pb-8', steady && 'min-h-[382px]')}
          data-motion={shown.motion}
        >
          {title ? (
            <div className="mb-2.5 flex flex-col items-center gap-2 text-center">
              <h1 className="text-2xl leading-tight font-semibold tracking-[-0.02em] text-balance break-keep text-ink">{title}</h1>
              {showApp && app ? (
                <AppLine app={app} />
              ) : description ? (
                <p className="text-sm text-ink-2 text-balance break-keep">{description}</p>
              ) : null}
            </div>
          ) : null}
          {account ? <AccountPill {...account} onChange={pending ? undefined : account.onChange} /> : null}
          {pending ? (
            <div className="flex justify-center py-6 text-ink-3">
              <Spinner className="wait-in" />
            </div>
          ) : (
            children
          )}
        </div>
      </div>
      <p className="mt-5 flex items-center gap-1.5 text-xs text-ink-2">
        <BrandMark className="h-auto w-[19px]" />
        WorkPass
      </p>
    </main>
  )
}

/** The application being opened: its small icon, when it has one, and its name. */
function AppLine({ app }: { app: AppBrand }) {
  const [failed, setFailed] = useState<string | null>(null)
  return (
    <p className="flex max-w-full items-center justify-center gap-2 text-sm text-ink-2">
      {app.icon && app.icon !== failed ? (
        <img src={app.icon} alt="" onError={() => setFailed(app.icon)} className="size-5 shrink-0 rounded-xs object-contain shadow-(--shadow-card)" />
      ) : null}
      <span className="min-w-0 wrap-anywhere">{app.name}</span>
    </p>
  )
}

/** Who is signing in, with the way back to choose another account. */
function AccountPill({ identifier, onChange, disabled }: AuthAccount) {
  return (
    <div className="flex h-11 items-center gap-2.5 rounded-full bg-surface-2 pr-4 pl-1.5">
      <Avatar aria-hidden="true">
        <AvatarFallback className="bg-background uppercase dark:bg-surface-3">{Array.from(identifier)[0]}</AvatarFallback>
      </Avatar>
      <span className="min-w-0 flex-1 truncate text-sm font-medium text-ink" title={identifier}>
        {identifier}
      </span>
      {onChange ? (
        <Button
          type="button"
          variant="link"
          size="sm"
          // Always underlined here (Noon's link shows its line on hover), with a larger area to touch than its two letters.
          className="relative shrink-0 text-[13px] text-ink-2 decoration-current! after:absolute after:-inset-2.5 hover:text-ink focus-visible:shadow-(--focus-ring)!"
          aria-label="계정 변경"
          disabled={disabled}
          onClick={onChange}
        >
          변경
        </Button>
      ) : null}
    </div>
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
