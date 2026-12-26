import { useEffect } from 'react'
import { apiFetch, sessionEnded } from '@/lib/api'
import { sessionUseListener } from '@/lib/session-use'
import { SESSION_USE_PATH } from '../../../../src/security/session-trust-contract'

/**
 * Mounted once above every route. Tells the server that the person is using the page, on a real tap or key press only:
 * the one thing from this app that keeps a sign-in alive. Silent unless the sign-in has ended.
 */
export function SessionUseReporter({ signedIn }: { signedIn: () => boolean }) {
  useEffect(() => {
    const listener = sessionUseListener({
      signedIn,
      send: () => apiFetch(SESSION_USE_PATH, { method: 'POST' }),
      ended: sessionEnded,
    })
    window.addEventListener('pointerdown', listener, { capture: true, passive: true })
    window.addEventListener('keydown', listener, { capture: true, passive: true })
    return () => {
      window.removeEventListener('pointerdown', listener, { capture: true })
      window.removeEventListener('keydown', listener, { capture: true })
    }
  }, [signedIn])
  return null
}
