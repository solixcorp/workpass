import { useQuery } from '@tanstack/react-query'
import { AppWindowIcon } from 'lucide-react'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { AuthBackdrop } from '@/components/auth-backdrop'
import { BrandMark } from '@/components/brand-mark'
import { OrganizationLogo } from '@/components/organization-logo'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Spinner } from '@/components/ui/spinner'
import { isBusy, type AttemptState } from '@/lib/attempt'
import { loginConfigQuery } from '@/lib/fingerprint'

/** How a step comes in: the page's first arrival, or a move forward or back through the sign-in. */
export type AuthMotion = 'enter' | 'forward' | 'back'

type Organization = { name: string; logo?: string | null }

type CardProps = {
  title?: string
  /** Kept above the description on every later step: where the person is going ("…에 로그인하려면"). */
  destination?: string
  description?: string
  /** The account the step is about, with whatever changes it on its right. */
  account?: { identifier: string; action?: ReactNode }
  /** Changes whenever a new step is shown; the step then comes in from `direction`. */
  step?: number
  direction?: Exclude<AuthMotion, 'enter'>
  /** The card was on the page already (another part of it draws this step), so it does not arrive again. */
  entered?: boolean
  /** The first step is there at once: a screen people only pass through must not arrive like a page. */
  still?: boolean
  backdrop?: boolean
  plain?: boolean
  /** Under the step, in a space that is always kept, so nothing moves when it fills. */
  status?: ReactNode
  /** The step's own controls say most of it, so less space is kept. */
  shortStatus?: boolean
  children?: ReactNode
}

/**
 * The screens around signing in that open no application (logout, activation, device check, errors): the
 * card with the organization's tile and name on top.
 */
export function AuthShell({ badge, ...props }: CardProps & { /** On the tile, instead of the name under it: an error is about no organization. */ badge?: ReactNode }) {
  const config = useQuery(loginConfigQuery)
  // The whole screen arrives at once. If the config cannot be read, the card still shows, without the name.
  // An error waits for nothing: whatever broke may have broken the config too.
  if (config.isPending && !badge) return <AuthWait />
  const organization = config.data?.organization
  return (
    <AuthCard
      {...props}
      hero={
        <div className="flex flex-col items-center gap-2.5 text-center">
          <span className="relative inline-flex">
            <OrganizationLogo src={organization?.logo ?? null} />
            {badge}
          </span>
          {organization && !badge ? (
            <p className="max-w-full text-sm font-medium text-balance wrap-anywhere text-ink-2">{organization.name}</p>
          ) : null}
        </div>
      }
    />
  )
}

/**
 * The sign-in to an application: the organization's tile, three dots and the application's icon, in the
 * same place on every step. The dots are the progress of the running request.
 */
export function SignInShell({
  organization,
  app,
  state,
  busy = isBusy(state),
  ...props
}: CardProps & {
  organization?: Organization
  /** Null: the server does not know the application, so none is shown. Undefined: not read yet. */
  app?: { name: string; icon: string | null } | null
  state: AttemptState
  /** Fades what cannot be used. Off for a wait the person can leave or repeat at any time. */
  busy?: boolean
}) {
  return (
    <AuthCard
      {...props}
      steady
      busy={busy}
      hero={
        <div className="auth-hero" data-stage={state.stage}>
          <OrganizationLogo src={organization?.logo ?? null} />
          {app === null ? null : (
            <>
              <span className="auth-dots" aria-hidden="true">
                <i />
                <i />
                <i />
              </span>
              <AppIcon src={app?.icon ?? null} />
            </>
          )}
        </div>
      }
    />
  )
}

/**
 * One card on a barely tinted page. The hero stays put; under it each step has one centred title, a line
 * or two about it, the account once it is known, and then its fields or choices.
 *
 * Motion is short and never in the way (index.css, "Sign-in motion"): the page rises in once, row by
 * row; a new step slides in from the side it came from; nothing animates out. The card is anchored to
 * the top so the hero does not move while steps of different heights swap under it.
 */
function AuthCard({
  title,
  destination,
  description,
  account,
  steady = false,
  busy = false,
  step = 0,
  direction = 'forward',
  entered = false,
  still = false,
  backdrop = true,
  plain = false,
  hero,
  status,
  shortStatus = false,
  children,
}: CardProps & { hero: ReactNode; steady?: boolean; busy?: boolean }) {
  // The motion belongs to the step, decided once when it changes: typing in a field must not replay it.
  const [shown, setShown] = useState<{ step: number; motion: AuthMotion | 'none' }>({ step, motion: still ? 'none' : entered ? direction : 'enter' })
  if (shown.step !== step) setShown({ step, motion: direction })

  // The pressed control leaves with its step. A field that takes the focus itself has it by now;
  // otherwise the new title gets it, so a keyboard or screen reader goes on from there.
  const heading = useRef<HTMLHeadingElement>(null)
  const told = useId()
  const [arrives] = useState(!entered && !still)
  const seen = useRef(entered ? NaN : step)
  useEffect(() => {
    if (seen.current === step) return
    seen.current = step
    if (!document.activeElement || document.activeElement === document.body) heading.current?.focus({ preventScroll: true })
  }, [step])

  return (
    <main className={cn('auth-page relative isolate flex min-h-svh flex-col items-center px-4', plain ? 'justify-center py-6' : 'pt-[max(20px,5vh)] pb-8 sm:pt-[max(32px,8vh)]')}>
      {backdrop && !plain ? <AuthBackdrop arrives={arrives} /> : null}
      <div
        className={cn('auth-card flex w-full max-w-[400px] flex-col rounded-xl px-5 pt-9 sm:px-8', plain && 'border shadow-none!', arrives && 'auth-enter', steady ? 'min-h-[592px] pb-3' : 'pb-7 sm:pb-8')}
        aria-busy={busy || undefined}
        data-busy={busy || undefined}
      >
        <div className="mb-5 flex justify-center">{hero}</div>
        <div key={shown.step} className="auth-form auth-step group/auth-step flex flex-col gap-3.5" data-motion={shown.motion}>
          {title ? (
            <div className="mb-2 flex flex-col items-center gap-2 text-center group-has-[>[data-slot=step-up-help]]/auth-step:sr-only">
              <h1
                ref={heading}
                tabIndex={-1}
                aria-describedby={destination || description ? told : undefined}
                className="max-w-full text-2xl leading-tight font-semibold tracking-[-0.02em] text-balance break-keep wrap-anywhere text-ink outline-none"
              >
                {title}
              </h1>
              {destination || description ? (
                <p id={told} className="max-w-full text-sm leading-[1.5] text-balance break-keep wrap-anywhere text-ink-2">
                  {destination ? <span className="block">{destination} </span> : null}
                  {description}
                </p>
              ) : null}
            </div>
          ) : null}
          {account ? <AccountPill {...account} /> : null}
          {children}
        </div>
        {status ? <div className={cn('mt-auto pt-3', shortStatus ? 'min-h-[68px]' : 'min-h-[112px]')}>{status}</div> : null}
      </div>
      <p className="auth-foot mt-4 flex items-center gap-1.5 rounded-full px-3 py-1 text-xs text-ink-2">
        <BrandMark className="size-3.5" />
        WorkPass
      </p>
    </main>
  )
}

/** The application being opened. Without an icon: the same neutral window the portal shows. */
function AppIcon({ src }: { src: string | null }) {
  const [failed, setFailed] = useState<string | null>(null)
  if (src && src !== failed) {
    return <img src={src} alt="" onError={() => setFailed(src)} className="size-14 shrink-0 rounded-[14px] object-contain dark:outline dark:-outline-offset-1 dark:outline-border-strong" />
  }
  return (
    <span aria-hidden="true" className="grid size-14 shrink-0 place-items-center rounded-[14px] bg-surface-2 text-ink">
      <AppWindowIcon className="size-6.5" strokeWidth={1.7} />
    </span>
  )
}

/** Who is signing in, with the way back to choose another account. */
function AccountPill({ identifier, action }: { identifier: string; action?: ReactNode }) {
  return (
    <div data-slot="auth-account" className="flex h-11 items-center gap-2.5 rounded-full bg-surface-2 pr-4 pl-1.5">
      <Avatar aria-hidden="true">
        <AvatarFallback className="bg-background uppercase dark:bg-surface-3">{Array.from(identifier)[0]}</AvatarFallback>
      </Avatar>
      <span className="min-w-0 flex-1 truncate text-sm font-medium text-ink" title={identifier}>
        {identifier}
      </span>
      {action}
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
