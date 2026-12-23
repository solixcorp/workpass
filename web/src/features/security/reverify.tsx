import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { ApiError } from '@/lib/api'
import { enrollmentQuery } from '@/lib/mfa'
import { VerificationDialog } from './mfa-section'

/** Did the server refuse because this session has to re-prove the password and a second check first? */
export function needsReverification(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403 && (error.body as { code?: unknown } | null)?.code === 'verification_required'
}

/**
 * Changes that touch a second factor (such as the phone that receives codes) need the same fresh
 * password and second check as adding one. `ask(then)` runs that check when it is still owed and
 * calls `then` once it is done; render `dialog` somewhere in the screen.
 */
export function useReverification() {
  const enrollment = useQuery(enrollmentQuery)
  const [pending, setPending] = useState<(() => void) | null>(null)

  useEffect(() => {
    if (pending && enrollment.data && !enrollment.data.verification.required) {
      const then = pending
      setPending(null)
      then()
    }
  }, [pending, enrollment.data])

  async function ask(then: () => void) {
    const view = (await enrollment.refetch()).data
    if (view && !view.verification.required) then()
    else setPending(() => then)
  }

  const dialog = enrollment.data ? (
    <VerificationDialog view={enrollment.data} open={pending !== null} onClose={() => setPending(null)} />
  ) : null

  return { ask, dialog }
}
