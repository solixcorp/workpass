import { ApiError, NetworkError } from '@/lib/api'
import { AUTHORIZE_PATH, authorizeSearchFromSignedQuery, rememberSignedQuery } from '@/lib/authorize-url'

/**
 * A new signed request for the same sign-in, without leaving the page. A signed request lives ten
 * minutes; after that nothing can be finished with it. The browser asks the authorization endpoint the
 * way a reload would, follows it to the sign-in screen (all on this site while nobody is signed in) and
 * reads the new request from the address it ends on.
 *
 * Null when the server did not start a sign-in: then only opening the address itself shows why.
 */
export async function freshSignedRequest(oq: string, signal?: AbortSignal): Promise<string | null> {
  const answer = await get(authorizeAddress(oq), signal)
  let landed = new URL(answer.url)
  // To a script the endpoint names the next address in JSON instead of redirecting to it.
  if (answer.next && answer.next.origin === window.location.origin && answer.next.pathname === '/sign-in') {
    landed = new URL((await get(answer.next.toString(), signal)).url)
  }
  const fresh = landed.origin === window.location.origin && landed.pathname === '/login' ? landed.searchParams.get('oq') : null
  // The address in the bar stays the same; a hot reload or a navigation must find the new request behind it.
  if (fresh) rememberSignedQuery(authorizeSearchFromSignedQuery(fresh) ?? '', fresh)
  return fresh
}

async function get(address: string, signal?: AbortSignal): Promise<{ url: string; next: URL | null }> {
  let response: Response
  let text: string
  try {
    response = await fetch(address, { credentials: 'same-origin', headers: { Accept: 'text/html' }, signal })
    text = await response.text()
  } catch (error) {
    throw error instanceof DOMException && error.name === 'AbortError' ? error : new NetworkError(error)
  }
  if (response.status >= 500) throw new ApiError(response.status, `Request failed (${response.status})`, null, response.headers)
  try {
    return { url: response.url, next: new URL((JSON.parse(text) as { url: string }).url, window.location.origin) }
  } catch {
    return { url: response.url, next: null }
  }
}

/**
 * The signed request inside an address that leads back to the sign-in screen. The server answers with
 * one when the session it has is not enough (an app that asks for a new sign-in, or a recent one).
 */
export function signInAgain(url: string): string | null {
  const target = new URL(url, window.location.origin)
  return target.origin === window.location.origin && target.pathname === '/sign-in' ? target.search.slice(1) || null : null
}

const RESTARTED = 'wp.sign-in.restarted'

/** Whether this tab may start over by itself. Not twice within a minute: that would go round without end. */
export function onceMore(now = Date.now()): boolean {
  try {
    const last = Number(sessionStorage.getItem(RESTARTED))
    if (last && now - last < 60_000) return false
    sessionStorage.setItem(RESTARTED, String(now))
    return true
  } catch {
    return false
  }
}

/** Where this sign-in starts from the beginning. */
export function authorizeAddress(oq: string): string {
  const search = authorizeSearchFromSignedQuery(oq)
  return search ? `${AUTHORIZE_PATH}${search}` : '/auth/login'
}
