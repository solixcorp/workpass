import { useNavigate, useRouterState } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { thisBrowser } from '@/lib/approval-place'
import { pairingApi } from '@/lib/pairing/api'
import { isTerminal } from '@/lib/pairing/state'
import { pairingDismissed } from './showing'

/**
 * The installed app was open already when registering started on the computer: coming back to it goes to the pairing.
 * As the app opens, the router sees to it (router.tsx).
 */
export function PairingWaiting() {
  const [app] = useState(() => { const here = thisBrowser(); return here.kind !== 'computer' && here.standalone })
  const navigate = useNavigate()
  const elsewhere = useRouterState({ select: ({ location }) => location.pathname !== '/security' || new URLSearchParams(location.searchStr).get('view') !== 'push' })
  useEffect(() => {
    if (!app || !elsewhere) return
    const controller = new AbortController()
    const look = () => {
      if (document.hidden) return
      pairingApi.current(controller.signal).then((value) => {
        if (value && !isTerminal(value) && !pairingDismissed(value.id)) void navigate({ to: '/security', search: { view: 'push' } as never })
      }, () => undefined)
    }
    document.addEventListener('visibilitychange', look)
    window.addEventListener('pageshow', look)
    return () => {
      controller.abort()
      document.removeEventListener('visibilitychange', look)
      window.removeEventListener('pageshow', look)
    }
  }, [app, elsewhere, navigate])
  return null
}
