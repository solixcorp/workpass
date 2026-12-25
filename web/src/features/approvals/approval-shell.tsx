import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Button } from '@/components/ui/button'
import { StepUpBanner } from '@/features/auth/step-up-banner'
import { sessionQuery } from '@/lib/queries'

/**
 * The card of a screen that answers a request from another app or device: whose account answers, the check this
 * session still owes, and no console around it.
 */
export function ApprovalShell({ title, description, step, leave = false, plain = false, children }: {
  title: string
  description?: string
  step?: number
  /** Nothing is left to answer here: offer the way to the portal. */
  leave?: boolean
  plain?: boolean
  children: ReactNode
}) {
  const { data: session } = useQuery(sessionQuery)
  return (
    <AuthShell title={title} description={description} step={step} plain={plain} account={session ? { identifier: session.user.email } : undefined}>
      <StepUpBanner />
      {children}
      {leave ? (
        <Button type="button" variant="outline" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
          내 앱으로 가기
        </Button>
      ) : null}
    </AuthShell>
  )
}
