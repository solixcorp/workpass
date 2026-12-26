import { useSyncExternalStore } from 'react'
import { ADMIN_REAUTH_CODE, ADMIN_REAUTH_HOURS } from '../../../src/security/session-trust-contract'

export const ADMIN_REAUTH_TEXT = `관리자 화면은 로그인한 지 ${ADMIN_REAUTH_HOURS}시간이 지나면 다시 로그인해야 해요.`

type Place = { pathname: string; search: string; hash: string }

export function isAdminReauth(status: number, body: unknown): boolean {
  return status === 403 && (body as { code?: unknown } | null)?.code === ADMIN_REAUTH_CODE
}

/** A page of this site to come back to: no other address, no `//host` and no `/\host`, which browsers read as one. */
export function returnPath(path: string): string | null {
  return path.startsWith('/') && !path.startsWith('//') && !path.includes('\\') && ![...path].some((char) => char.charCodeAt(0) < 32) ? path : null
}

const inConsole = (pathname: string) => /^\/admin(\/|$)/.test(pathname)

/** Where to be after the new sign-in: the admin page that is open now. Null when the page is no admin page. */
export function returnAfterReauth(place: Place): string | null {
  return inConsole(place.pathname) ? returnPath(`${place.pathname}${place.search}${place.hash}`) : null
}

type State = { path: string } | null
let state: State = null
const listeners = new Set<() => void>()

export const adminReauth = (): State => state

export function subscribeAdminReauth(listener: () => void): () => void {
  listeners.add(listener)
  return () => void listeners.delete(listener)
}

function set(next: State) {
  state = next
  listeners.forEach((listener) => listener())
}

export const useAdminReauth = () => useSyncExternalStore(subscribeAdminReauth, adminReauth)

export function clearAdminReauth(): void {
  if (state) set(null)
}

/**
 * Every refused answer passes here. The first one that asks for a new sign-in, while an admin page is open, raises one
 * screen; the many requests of a page that fail together add nothing. A request of the sidebar from another page does not.
 */
export function noticeAdminReauth(status: number, body: unknown, place: Place | null = typeof window === 'undefined' ? null : window.location): boolean {
  if (!isAdminReauth(status, body) || !place) return false
  const path = returnAfterReauth(place)
  if (path && !state) set({ path })
  return true
}
