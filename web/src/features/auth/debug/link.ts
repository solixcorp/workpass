import type { AttemptState } from '@/lib/attempt'
import type { FederationProvider } from '@/lib/federation'
import type { IdxState } from '@/lib/idx'
import type { StepUpUi } from '@/lib/step-up'
import type { DebugServer } from './server'

/**
 * The sign-in's debug panel: it opens every step and gives every answer without a real account. All of
 * this folder is for development builds only: main.tsx and login-page.tsx reach it behind
 * `import.meta.env.DEV`, and a production build leaves it out.
 *
 * Turn it on with `?debug=1` on any page of the development server, off with `?debug=0`. It is
 * remembered for the tab, because the way to the sign-in screen does not keep the parameter.
 */
const KEY = 'workpass:debug'

export function debugOn(
  page: { search: string; storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> } = { search: window.location.search, storage: window.sessionStorage },
): boolean {
  try {
    const asked = new URLSearchParams(page.search).get('debug')
    if (asked === '1') page.storage.setItem(KEY, '1')
    else if (asked !== null) page.storage.removeItem(KEY)
    return page.storage.getItem(KEY) === '1'
  } catch {
    return false
  }
}

/** A step to put on the screen, whatever came before it. */
export type DebugStep = {
  screen: IdxState
  second?: StepUpUi
  enroll?: boolean
  /** What proved the person so far; none before a credential. */
  proof?: string[]
  /** The password was already accepted when the one-time code is asked for. */
  passwordRight?: boolean
  provider?: FederationProvider | null
  then?: 'load' | 'finish'
}

/** What the sign-in page tells the panel, and lets it do. */
export type DebugPage = {
  step: 'load' | 'idx' | 'second' | 'enroll' | 'done'
  /** The step's action, as the server names it. */
  action: string | null
  account: string
  /** The signed request this sign-in belongs to. */
  request: string
  state: AttemptState
  open: (step: DebugStep) => void
}

/** The one thing the page and the panel share. `server` stays null until the panel has loaded. */
export const debugLink = {
  server: null as DebugServer | null,
  /** Takes every request of the page, with the browser's own `fetch` to pass it on. */
  fetch: null as ((real: typeof fetch, input: RequestInfo | URL, init?: RequestInit) => Promise<Response>) | null,
  page: null as DebugPage | null,
  listeners: new Set<() => void>(),
  publish(page: DebugPage | null): void {
    debugLink.page = page
    debugLink.listeners.forEach((listener) => listener())
  },
}
