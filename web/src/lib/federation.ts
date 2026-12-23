import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch, NetworkError } from '@/lib/api'

/** An outside service whose accounts may sign in here. */
export type FederationProvider = { slug: string; name: string; kind: string; loginUrl: string }

const LOOKUP_LIMIT = 2000

const usable = (provider: FederationProvider | null | undefined): provider is FederationProvider =>
  typeof provider?.name === 'string' && typeof provider.loginUrl === 'string' && provider.loginUrl.startsWith('/auth/federation/')

export const federationProvidersQuery = queryOptions({
  queryKey: ['federation', 'providers'],
  queryFn: async () => ((await apiFetch<{ providers?: FederationProvider[] }>('/api/federation/providers')).providers ?? []).filter(usable),
  staleTime: 60_000,
})

/**
 * The service the address's domain belongs to. It says nothing about whether the address has an account.
 * Only a recommendation hangs on it, so not being able to tell, or not in time, is the same as none.
 */
export async function federationFor(email: string): Promise<FederationProvider | null> {
  try {
    const answer = await apiFetch<{ provider?: FederationProvider | null }>(`/api/federation/lookup?email=${encodeURIComponent(email)}`, { signal: AbortSignal.timeout(LOOKUP_LIMIT) })
    return usable(answer?.provider) ? answer.provider : null
  } catch {
    return null
  }
}

/** Where the sign-in with a service begins; it ends at `returnTo`, a path of this site. */
export const federationStart = (provider: FederationProvider, returnTo: string) => `${provider.loginUrl}?redirect=${encodeURIComponent(returnTo)}`

/**
 * Asks whether the start address would lead on to the service. Opening it while it cannot would show the
 * person a page of code; an answer that is no redirect is thrown like any other refused request.
 */
export async function checkFederationStart(address: string, signal: AbortSignal): Promise<void> {
  let response: Response
  try {
    response = await fetch(address, { credentials: 'same-origin', redirect: 'manual', signal })
  } catch (error) {
    throw error instanceof DOMException && error.name === 'AbortError' ? error : new NetworkError(error)
  }
  if (response.type !== 'opaqueredirect') throw new ApiError(response.status, `Request failed (${response.status})`, null, response.headers)
}

// ── Coming back without having been let in ─────────────────────────────────────────────────────────
// The server only says "denied" and forgets where the person was going, so this tab remembers it.

const LEFT_FOR = 'wp.federation.return'
const DENIED = 'wp.federation.denied'
const KEPT_MS = 10 * 60_000

type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
const tab = (): Store => window.sessionStorage

function take(store: () => Store, key: string, now: number): string | null {
  try {
    const { value, at } = JSON.parse(store().getItem(key) ?? 'null') as { value: string; at: number }
    store().removeItem(key)
    return now - at < KEPT_MS ? value : null
  } catch {
    return null
  }
}

function keep(store: () => Store, key: string, value: string, now: number): void {
  try {
    store().setItem(key, JSON.stringify({ value, at: now }))
  } catch {
    /* storage unavailable: the sign-in just starts from the portal */
  }
}

export const rememberReturn = (returnTo: string, store = tab, now = Date.now()) => keep(store, LEFT_FOR, returnTo, now)

/** The service's account was refused: where to start the sign-in again. The next screen says why. */
export function federationDenied(store = tab, now = Date.now()): string | null {
  keep(store, DENIED, '1', now)
  return take(store, LEFT_FOR, now)
}

/** Whether this sign-in follows a refused one. True once. */
export const takeDenied = (store = tab, now = Date.now()): boolean => take(store, DENIED, now) !== null

/** A name as a button can hold it. */
export const shortName = (name: string) => (name.length > 20 ? `${name.slice(0, 19).trimEnd()}…` : name)
