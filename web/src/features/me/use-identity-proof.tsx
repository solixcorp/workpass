import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { VerificationDialog } from '@/features/security/mfa-section'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { PasswordProofDialog } from './password-proof-dialog'

/*
 * The proof the server asks before the e-mail or login name changes: the password again, and an enrolled second
 * factor if there is one. Unlike adding a factor, an account without one needs the password only.
 */
const proven = (view: EnrollmentView) => view.verification.steps.passwordOk && (view.verification.steps.secondMode === 'email' || view.verification.steps.secondOk)

/**
 * `ask(then)` shows the check and calls `then` once it is passed. It answers false when this side already counts
 * it as passed, so the caller shows the refusal instead of asking round again. `onCancel` hears a closed dialog.
 */
export function useIdentityProof(onCancel: () => void) {
  const enrollment = useQuery(enrollmentQuery)
  const [pending, setPending] = useState<(() => void) | null>(null)

  async function ask(then: () => void): Promise<boolean> {
    const view = (await enrollment.refetch()).data
    if (!view || proven(view)) return false
    setPending(() => () => {
      setPending(null)
      then()
    })
    return true
  }

  const view = enrollment.data
  const passed = useRef<(() => void) | null>(null)
  useEffect(() => {
    // Passed: go on with what was asked, once.
    if (!pending || !view || !proven(view) || passed.current === pending) return
    passed.current = pending
    pending()
  }, [pending, view])

  function cancel() {
    setPending(null)
    onCancel()
  }

  const dialog = !view || pending === null ? null : view.verification.steps.secondMode === 'email' && !view.verification.blockedReason ? (
    <PasswordProofDialog onClose={cancel} />
  ) : (
    <VerificationDialog view={view} open onClose={cancel} />
  )

  return { ask, dialog }
}
