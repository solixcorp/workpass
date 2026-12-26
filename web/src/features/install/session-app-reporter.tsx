import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { apiFetch } from '@/lib/api'
import { isStandalone, onComputer, thisBrowser } from '@/lib/approval-place'
import { sessionQuery, stepUpQuery } from '@/lib/queries'
import { SESSION_APP_PATH, type SessionApp } from '../../../../src/security/session-trust-contract'
import { tellSessionApp } from './session-app'

const tried = new Set<string>()

/** Mounted once above every route. In the installed app it tells the server about the signed-in session, silently. */
export function SessionAppReporter() {
  // Phones and tablets only: on a computer the installed app is refused and asks the server nothing (DesktopAppGate).
  const [computer] = useState(() => onComputer(thisBrowser(), navigator.platform, navigator.maxTouchPoints))
  const app = !computer && isStandalone()
  const { data: session } = useQuery({ ...sessionQuery, enabled: app })
  const sessionId = session?.session.id
  // Told only once nothing is left to prove: a code answered after sign-in keeps the same session, and a refusal is
  // remembered for it.
  const { data: stepUp } = useQuery({ ...stepUpQuery, enabled: app && Boolean(sessionId) })
  const proved = stepUp?.required === false

  useEffect(() => {
    if (!app || !proved || !sessionId || tried.has(sessionId)) return
    tried.add(sessionId)
    void tellSessionApp(sessionId, () => apiFetch<SessionApp>(SESSION_APP_PATH, { method: 'POST', body: '{}' }))
  }, [app, proved, sessionId])

  return null
}
