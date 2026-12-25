/**
 * The invitation code of a mail's link (`/accounts#invite=…`). It is taken out of
 * the address before anything else happens and kept for this tab, because the
 * way through the sign-in screen would otherwise carry it to the server or lose it.
 */
const KEY = 'workpass.invite'

/** Moves a code from the address to the tab. Returns the address to come back to, without it. */
export function keepInvite(href: string): string {
  const [path, hash = ''] = href.split('#')
  const token = new URLSearchParams(hash).get('invite')
  if (!token) return href
  try {
    window.sessionStorage.setItem(KEY, token)
  } catch {
    // Without storage the person can still ask for the code itself.
  }
  window.history.replaceState(window.history.state, '', path)
  return path!
}

export function heldInvite(): string | null {
  try {
    return window.sessionStorage.getItem(KEY)
  } catch {
    return null
  }
}

export function dropInvite(): void {
  try {
    window.sessionStorage.removeItem(KEY)
  } catch {
    // nothing was kept
  }
}
