import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { UserIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Separator } from '@/components/ui/separator'
import { appBrandQuery } from '@/lib/app-brand'
import { loginConfigQuery } from '@/lib/fingerprint'

/**
 * The sign-in card. The header (organization, app icon, "<App>에 로그인") is
 * always on screen; only the body folds shut to the header's edge and opens
 * again, so loading and step changes never make the card appear from nothing.
 */
export function AuthShell({
  folded = false,
  identifier,
  badge,
  heading,
  children,
}: {
  folded?: boolean
  identifier?: string
  /** A title for screens that are not a sign-in to one application. */
  heading?: string
  badge?: ReactNode
  children?: ReactNode
}) {
  const { data } = useQuery(loginConfigQuery)
  // The sign-in belongs to the application that asked for it, not always to WorkPass.
  const { oq } = useSearch({ strict: false }) as { oq?: string }
  const brandQuery = useQuery({ ...appBrandQuery(oq ?? ''), enabled: Boolean(oq) })
  const waiting = Boolean(oq) && brandQuery.isPending
  const app = brandQuery.data ?? data?.app
  return (
    // Noon's sign-in: the pure base, one hairline card (20px radius, no shadow). On phones the card
    // lets go of its border and becomes the page.
    <main className="flex min-h-svh items-center justify-center bg-background p-0 sm:p-6">
      <div className="w-full max-w-[440px] overflow-hidden bg-background sm:rounded-xl sm:border">
        <div className="flex min-h-44 flex-col items-center justify-center gap-3 px-6 py-8">
          {data && app && !waiting ? (
            <div className="fold-fade flex flex-col items-center gap-3 text-center">
              <span className="text-sm text-ink-2">{data.organization.name}</span>
              {heading ? null : app.icon ? (
                <span className="relative size-12 overflow-hidden rounded-md after:absolute after:inset-0 after:rounded-md after:shadow-[inset_0_0_0_1px_var(--border)]">
                  <img src={app.icon} alt="" className="size-full object-cover" />
                </span>
              ) : null}
              <span className="text-xl font-semibold tracking-[-0.01em] text-balance">{heading ?? app.signInTitle}</span>
            </div>
          ) : null}
        </div>
        <div className="fold" data-folded={folded}>
          <div className="fold-inner">
            {badge ? (
              <div className="relative flex justify-center">
                <Separator className="absolute top-1/2" />
                <div className="relative flex size-10 items-center justify-center rounded-full border bg-background text-ink-2 [&_svg:not([class*='size-'])]:size-[18px]">
                  {badge}
                </div>
              </div>
            ) : (
              <Separator />
            )}
            <div className="flex flex-col gap-6 px-6 pt-6 pb-8 sm:px-10">
              {identifier ? (
                <div className="flex justify-center">
                  <div className="flex h-9 max-w-full items-center gap-2 rounded-full bg-surface-2 px-3.5 text-sm">
                    <UserIcon className="size-4 shrink-0 text-ink-3" />
                    <span className="truncate">{identifier}</span>
                  </div>
                </div>
              ) : null}
              {children}
            </div>
          </div>
        </div>
      </div>
    </main>
  )
}
